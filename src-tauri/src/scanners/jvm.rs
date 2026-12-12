//! Bounded, read-only classfile walk. Data is never loaded into a VM. Only actual
//! instructions in a method with its own injection target count as behaviour.
use crate::models::ScannerModCapability;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Default)]
struct Entry<'a> {
    tag: u8,
    a: u16,
    b: u16,
    text: &'a str,
}
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(count)?;
        let result = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(result)
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn word(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn int(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn sized(&mut self) -> Option<&'a [u8]> {
        let n = self.int()?;
        self.take(n as usize)
    }
    fn pool(&mut self) -> Option<Vec<Entry<'a>>> {
        let n = self.word()? as usize;
        if n == 0 || n > self.bytes.len() {
            return None;
        }
        let mut cp = vec![Entry::default(); n];
        let mut i = 1;
        while i < n {
            let e = &mut cp[i];
            e.tag = self.byte()?;
            match e.tag {
                1 => {
                    let len = self.word()? as usize;
                    e.text = std::str::from_utf8(self.take(len)?).unwrap_or("");
                }
                3 | 4 => {
                    e.a = self.word()?;
                    e.b = self.word()?;
                }
                5 | 6 => {
                    self.take(8)?;
                    i += 1;
                    if i >= n {
                        return None;
                    }
                }
                7 | 8 | 16 | 19 | 20 => e.a = self.word()?,
                9..=12 | 17 | 18 => {
                    e.a = self.word()?;
                    e.b = self.word()?;
                }
                15 => {
                    self.byte()?;
                    self.word()?;
                }
                _ => return None,
            }
            i += 1;
        }
        Some(cp)
    }
}
fn utf<'a>(cp: &[Entry<'a>], i: u16) -> Option<&'a str> {
    let e = cp.get(i as usize)?;
    (e.tag == 1).then_some(e.text)
}
fn class_name<'a>(cp: &[Entry<'a>], i: u16) -> Option<&'a str> {
    let e = cp.get(i as usize)?;
    if e.tag != 7 {
        return None;
    }
    utf(cp, e.a)
}
fn member<'a>(cp: &[Entry<'a>], i: u16, op: u8) -> Option<(&'a str, &'a str, &'a str)> {
    let r = cp.get(i as usize)?;
    if !matches!(
        (op, r.tag),
        (0xb2..=0xb5, 9) | (0xb6, 10) | (0xb7..=0xb8, 10 | 11) | (0xb9, 11)
    ) {
        return None;
    }
    let nt = cp.get(r.b as usize)?;
    if nt.tag != 12 {
        return None;
    }
    Some((class_name(cp, r.a)?, utf(cp, nt.a)?, utf(cp, nt.b)?))
}

#[derive(Default)]
struct Attrs<'a> {
    targets: Vec<&'a str>,
    hooks: Vec<&'a str>,
    code: Option<&'a [u8]>,
    overwrite: bool,
}
fn annotation_value<'a>(
    r: &mut Reader<'a>,
    cp: &[Entry<'a>],
    depth: u8,
    out: &mut Vec<&'a str>,
) -> Option<()> {
    if depth > 12 {
        return None;
    }
    match r.byte()? {
        b's' | b'c' => {
            let val = utf(cp, r.word()?)?;
            if val.len() <= 512 && out.len() < 32 {
                out.push(val);
            }
        }
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' => {
            r.word()?;
        }
        b'e' => {
            r.take(4)?;
        }
        b'@' => {
            r.word()?;
            for _ in 0..r.word()? {
                r.word()?;
                annotation_value(r, cp, depth + 1, &mut Vec::new())?;
            }
        }
        b'[' => {
            for _ in 0..r.word()? {
                annotation_value(r, cp, depth + 1, out)?;
            }
        }
        _ => return None,
    }
    Some(())
}
fn attributes<'a>(r: &mut Reader<'a>, cp: &[Entry<'a>]) -> Option<Attrs<'a>> {
    let mut a = Attrs::default();
    for _ in 0..r.word()? {
        let name = utf(cp, r.word()?)?;
        let mut v = Reader::new(r.sized()?);
        if name == "Code" {
            if a.code.is_some() {
                return None;
            }
            v.take(4)?;
            let bytes = v.sized()?;
            if bytes.is_empty() || bytes.len() > 65535 {
                return None;
            }
            a.code = Some(bytes);
            let handlers = v.word()?;
            v.take(handlers as usize * 8)?;
            for _ in 0..v.word()? {
                v.word()?;
                v.sized()?;
            }
            if v.pos != v.bytes.len() {
                return None;
            }
        } else if matches!(
            name,
            "RuntimeVisibleAnnotations" | "RuntimeInvisibleAnnotations"
        ) {
            for _ in 0..v.word()? {
                let ty = utf(cp, v.word()?)?;
                let inject = matches!(
                    ty,
                    "Lorg/spongepowered/asm/mixin/injection/Inject;"
                        | "Lorg/spongepowered/asm/mixin/injection/Redirect;"
                        | "Lorg/spongepowered/asm/mixin/injection/ModifyVariable;"
                        | "Lorg/spongepowered/asm/mixin/injection/ModifyConstant;"
                        | "Lorg/spongepowered/asm/mixin/injection/ModifyArg;"
                        | "Lcom/llamalad7/mixinextras/injector/ModifyReturnValue;"
                );
                if ty == "Lorg/spongepowered/asm/mixin/Overwrite;" {
                    a.overwrite = true;
                }
                for _ in 0..v.word()? {
                    let key = utf(cp, v.word()?)?;
                    if ty == "Lorg/spongepowered/asm/mixin/Mixin;"
                        && matches!(key, "value" | "targets")
                    {
                        annotation_value(&mut v, cp, 0, &mut a.targets)?;
                    } else if inject && key == "method" {
                        annotation_value(&mut v, cp, 0, &mut a.hooks)?;
                    } else {
                        annotation_value(&mut v, cp, 0, &mut Vec::new())?;
                    }
                }
            }
            if v.pos != v.bytes.len() {
                return None;
            }
        }
    }
    Some(a)
}

#[derive(Default)]
struct Ops {
    cancel: bool,
    replace: bool,
    ret_zero: bool,
    ret_one: bool,
    ret_distance: bool,
    delay_write_zero: bool,
    velocity_change: bool,
    rotation_change: bool,
    blindness: bool,
    use_check: bool,
    box_change: bool,
    expand: bool,
    box_read: bool,
}
const CLIENT: &[&str] = &["client/Minecraft", "client/MinecraftClient", "class_310"];
const NETWORK: &[&str] = &[
    "client/multiplayer/ClientPacketListener",
    "client/network/ClientPlayNetworkHandler",
    "class_634",
    "class_2602",
];
const LIVING: &[&str] = &[
    "world/entity/LivingEntity",
    "entity/LivingEntity",
    "class_1309",
];
const PLAYER: &[&str] = &[
    "world/entity/player/Player",
    "entity/player/PlayerEntity",
    "class_1657",
];
const LOCAL: &[&str] = &[
    "client/network/ClientPlayerEntity",
    "client/player/LocalPlayer",
    "class_746",
];
const ENTITY: &[&str] = &["world/entity/Entity", "entity/Entity", "class_1297"];
const CAMERA: &[&str] = &["client/render/Camera", "client/Camera", "class_4184"];
const EFFECTS: &[&str] = &[
    "entity/effect/StatusEffects",
    "world/effect/MobEffects",
    "class_1294",
];
const FOG: &[&str] = &[
    "client/render/BackgroundRenderer",
    "client/renderer/FogRenderer",
    "class_758",
];
fn mc(owner: &str, set: &[&str]) -> bool {
    owner
        .strip_prefix("net/minecraft/")
        .is_some_and(|name| set.contains(&name))
}
fn living(owner: &str) -> bool {
    mc(owner, LOCAL) || mc(owner, PLAYER) || mc(owner, LIVING)
}
fn operations(bytes: &[u8], cp: &[Entry<'_>], class: &str, target: &str) -> Option<Ops> {
    let mut r = Reader::new(bytes);
    let mut result = Ops::default();
    // Keep only immediate producers, never infer data flow across jumps or methods.
    let mut last = None;
    let mut stopped = false;
    while r.pos < bytes.len() {
        let op = r.byte()?;
        let mut value = None;
        match op {
            0x03 | 0x0b | 0x0e => value = Some(0),
            0x04 | 0x0c | 0x0f => value = Some(1),
            0x22 | 0x23 | 0x26 | 0x27 => value = Some(2),
            0x10 | 0x11 => {
                let arg = if op == 0x10 {
                    r.byte()? as u16
                } else {
                    r.word()?
                };
                if arg <= 1 {
                    value = Some(arg);
                }
            }
            0x12 | 0x13 => {
                let i = if op == 0x12 {
                    r.byte()? as u16
                } else {
                    r.word()?
                };
                let n = cp.get(i as usize)?;
                if matches!(n.tag, 3 | 4) && n.a == 0 && n.b == 0 {
                    value = Some(0);
                }
            }
            0xaa | 0xab => {
                r.take((4 - r.pos % 4) % 4)?;
                r.int()?;
                let count = if op == 0xaa {
                    let lo = r.int()? as i32;
                    let hi = r.int()? as i32;
                    let n = hi as i64 - lo as i64 + 1;
                    if !(1..=16384).contains(&n) {
                        return None;
                    }
                    n as usize * 4
                } else {
                    let n = r.int()?;
                    if n > 8192 {
                        return None;
                    }
                    n as usize * 8
                };
                r.take(count)?;
            }
            0xc4 => match r.byte()? {
                0x84 => {
                    r.take(4)?;
                }
                0x15..=0x19 | 0x36..=0x3a | 0xa9 => {
                    r.take(2)?;
                }
                _ => return None,
            },
            0xac..=0xb1 => {
                if !stopped && matches!(op, 0xac | 0xae | 0xaf) {
                    result.ret_zero |= last == Some(0);
                    result.ret_one |= last == Some(1);
                    result.ret_distance |= last == Some(2);
                }
                stopped = true;
            }
            0xb2..=0xb9 => {
                let (owner, name, desc) = member(cp, r.word()?, op)?;
                if op == 0xb9 {
                    if r.byte()? == 0 || r.byte()? != 0 {
                        return None;
                    }
                }
                if !stopped {
                    let current = if owner == class { target } else { owner };
                    if op == 0xb2
                        && mc(current, EFFECTS)
                        && matches!(
                            name,
                            "BLINDNESS" | "DARKNESS" | "field_5919" | "field_38092"
                        )
                    {
                        result.blindness = true;
                    }
                    if matches!(op, 0xb3 | 0xb5) {
                        if mc(current, CLIENT)
                            && matches!(
                                name,
                                "itemUseCooldown"
                                    | "rightClickDelay"
                                    | "rightClickDelayTimer"
                                    | "field_1752"
                            )
                            && desc == "I"
                            && last == Some(0)
                        {
                            result.delay_write_zero = true;
                        }
                        if mc(
                            current,
                            &[
                                "network/packet/s2c/play/EntityVelocityUpdateS2CPacket",
                                "network/protocol/game/ClientboundSetEntityMotionPacket",
                                "class_2743",
                            ],
                        ) && matches!(
                            name,
                            "velocityX"
                                | "velocityY"
                                | "velocityZ"
                                | "xa"
                                | "ya"
                                | "za"
                                | "field_12561"
                                | "field_12562"
                                | "field_12563"
                        ) {
                            result.velocity_change = true;
                        }
                        if (living(current) || mc(current, ENTITY))
                            && matches!(
                                name,
                                "yaw"
                                    | "pitch"
                                    | "yRot"
                                    | "xRot"
                                    | "headYaw"
                                    | "yHeadRot"
                                    | "field_6031"
                                    | "field_5965"
                            )
                        {
                            result.rotation_change = true;
                        }
                    }
                    if op >= 0xb6 {
                        if matches!(owner,"org/spongepowered/asm/mixin/injection/callback/CallbackInfo"|"org/spongepowered/asm/mixin/injection/callback/CallbackInfoReturnable"){
                            if name=="cancel"&&desc=="()V" {result.cancel=true;}
                            if name=="setReturnValue"&&desc=="(Ljava/lang/Object;)V" {
                                result.replace=true;result.ret_zero|=last==Some(0);result.ret_one|=last==Some(1);result.ret_distance|=last==Some(2);
                            }
                        }
                        if matches!(
                            owner,
                            "java/lang/Boolean"
                                | "java/lang/Integer"
                                | "java/lang/Float"
                                | "java/lang/Double"
                        ) && name == "valueOf"
                            && op == 0xb8
                        {
                            value = last;
                        }
                        if living(current) || mc(current, ENTITY) {
                            if matches!(
                                name,
                                "setVelocity"
                                    | "setDeltaMovement"
                                    | "method_18799"
                                    | "method_18800"
                                    | "method_5750"
                            ) && desc.ends_with(")V")
                            {
                                result.velocity_change = true;
                            }
                            if matches!(
                                name,
                                "setPitch"
                                    | "setYaw"
                                    | "setHeadYaw"
                                    | "setYRot"
                                    | "setXRot"
                                    | "setYHeadRot"
                                    | "method_5847"
                                    | "method_36456"
                                    | "method_36457"
                            ) && desc == "(F)V"
                            {
                                result.rotation_change = true;
                            }
                            if matches!(name, "isUsingItem" | "method_6115") && desc == "()Z" {
                                result.use_check = true;
                            }
                            result.box_change |= matches!(name, "setBoundingBox" | "method_5857")
                                && desc.ends_with(")V");
                            result.box_read |= matches!(name, "getBoundingBox" | "method_5829");
                        }
                        if mc(current, &["world/phys/AABB", "util/math/Box", "class_238"])
                            && matches!(name, "expand" | "inflate" | "method_1014")
                        {
                            result.expand = true;
                        }
                    }
                }
            }
            0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => {
                r.take(1)?;
            }
            0x14 | 0x84 | 0x99..=0xa8 | 0xbb | 0xbd | 0xc0 | 0xc1 | 0xc6 | 0xc7 => {
                r.take(2)?;
            }
            0xc5 => {
                r.take(3)?;
            }
            0xba | 0xc8 | 0xc9 => {
                r.take(4)?;
            }
            0xca..=0xff => return None,
            _ => {}
        }
        last = value;
    }
    Some(result)
}

use crate::models::ScannerMethodHash;
fn signal(id: &str, title: &str, level: &str, detail: String) -> ScannerModCapability {
    ScannerModCapability {
        id: Some(id.to_string()),
        kind: Some(level.into()),
        level: Some(level.into()),
        affects_verdict: Some(level == "cheat"),
        title: Some(title.into()),
        detail: Some(detail),
        ..Default::default()
    }
}
fn assess(target: &str, hook: &str, o: &Ops) -> Option<(&'static str, &'static str, &'static str)> {
    let hook = hook.split('(').next()?.rsplit(';').next()?;
    let net = mc(target, NETWORK);
    if (net
        && matches!(
            hook,
            "onEntityVelocityUpdate" | "handleSetEntityMotion" | "method_11132"
        )
        || living(target) && matches!(hook, "knockback" | "takeKnockback" | "method_6005"))
        && (o.cancel || o.velocity_change)
    {
        return Some(("anti_knockback", "Изменение отбрасывания", "cheat"));
    }
    if net
        && matches!(
            hook,
            "onPlayerPositionLook"
                | "handleMovePlayer"
                | "onEntitySetHeadYaw"
                | "handleRotateMob"
                | "handlePlayerRotation"
                | "onPlayerRotation"
                | "method_11157"
                | "method_11139"
                | "method_64554"
        )
        && (o.rotation_change || o.cancel || o.replace)
    {
        return Some(("server_rotation", "Подмена серверного поворота", "cheat"));
    }
    if mc(target, LOCAL)
        && matches!(hook, "shouldSlowDown" | "method_20303" | "isMovingSlowly")
        && o.ret_zero
        || mc(target, LOCAL)
            && matches!(hook, "tickMovement" | "aiStep" | "method_6007")
            && o.use_check
            && (o.cancel || o.ret_zero)
    {
        return Some(("no_slowdown", "Отключение замедления", "cheat"));
    }
    if mc(target, CAMERA)
        && matches!(hook, "clipToSpace" | "getMaxZoom" | "method_19318")
        && o.ret_distance
    {
        return Some((
            "camera_clip",
            "Обход ограничения расстояния камеры",
            "cheat",
        ));
    }
    if living(target)
        && matches!(
            hook,
            "clipAtLedge" | "isStayingOnGroundSurface" | "method_21825"
        )
        && o.ret_one
    {
        return Some(("safe_walk", "Подмена проверки края блока", "cheat"));
    }
    if living(target)
        && matches!(hook, "hasStatusEffect" | "hasEffect" | "method_6059")
        && o.blindness
        && o.ret_zero
    {
        return Some(("no_blindness", "Подмена эффекта слепоты или тьмы", "cheat"));
    }
    if mc(target, FOG)
        && matches!(hook, "applyFog" | "setupFog" | "method_3211")
        && (o.cancel || o.replace)
    {
        return Some(("no_fog", "Изменение тумана", "function"));
    }
    if net {
        return Some(("packet_hook", "Обработчик сетевого пакета", "capability"));
    }
    if mc(target, FOG)
        || mc(target, CAMERA)
        || target.starts_with("net/minecraft/client/render/")
        || target.starts_with("net/minecraft/client/renderer/")
    {
        return Some(("render_hook", "Изменение отрисовки", "capability"));
    }
    None
}

pub(super) fn inspect(
    bytes: &[u8],
    hash_methods: bool,
) -> Option<(Vec<ScannerModCapability>, Vec<ScannerMethodHash>)> {
    let mut r = Reader::new(bytes);
    if r.int()? != 0xcafebabe {
        return None;
    }
    r.take(4)?;
    let cp = r.pool()?;
    r.word()?;
    let class = class_name(&cp, r.word()?)?;
    r.word()?;
    let interfaces = r.word()?;
    r.take(interfaces as usize * 2)?;
    for _ in 0..r.word()? {
        r.take(6)?;
        for _ in 0..r.word()? {
            r.word()?;
            r.sized()?;
        }
    }
    let count = r.word()?;
    if count > 8192 {
        return None;
    }
    let mut methods = Vec::new();
    for _ in 0..count {
        r.word()?;
        let name = utf(&cp, r.word()?)?;
        let desc = utf(&cp, r.word()?)?;
        let mut a = attributes(&mut r, &cp)?;
        if a.overwrite {
            a.hooks.push(name);
        }
        if name.len() <= 180 && desc.len() <= 512 && a.code.is_some() {
            methods.push((name, desc, a));
        }
    }
    let class_attr = attributes(&mut r, &cp)?;
    if r.pos != bytes.len() {
        return None;
    }
    let target = match class_attr.targets.as_slice() {
        [one] => one
            .trim_start_matches('L')
            .trim_end_matches(';')
            .replace('.', "/"),
        _ => String::new(),
    };
    let mut ids = BTreeSet::new();
    let mut signals = Vec::new();
    let mut hashes = Vec::new();
    for (name, desc, a) in methods {
        let Some(code) = a.code else {
            continue;
        };
        let Some(o) = operations(code, &cp, class, &target) else {
            continue;
        };
        let before = signals.len();
        let mut add = |id: &'static str, title: &str, level: &str, detail: String| {
            if ids.insert(id) {
                signals.push(signal(id, title, level, detail));
            }
        };
        let label = format!("{}#{}", class.chars().take(200).collect::<String>(), name);
        if o.delay_write_zero {
            add(
                "fast_place",
                "Обнуление задержки ПКМ",
                "cheat",
                format!("{label} · PUTFIELD itemUseCooldown = 0"),
            );
        }
        if o.box_change && o.expand && o.box_read {
            add(
                "hitboxes",
                "Расширение хитбокса",
                "cheat",
                format!("{label} · getBoundingBox → expand → setBoundingBox"),
            );
        }
        if !target.is_empty() {
            for hook in a.hooks {
                if let Some((id, title, level)) = assess(&target, hook, &o) {
                    add(
                        id,
                        title,
                        level,
                        format!(
                            "{label} → {target}#{}",
                            hook.chars().take(120).collect::<String>()
                        ),
                    );
                }
            }
        }
        if hash_methods
            && name.len() <= 130
            && desc.len() <= 250
            && hashes.len() < 80
            && (signals.len() > before || !target.is_empty() || count <= 10)
        {
            hashes.push(ScannerMethodHash {
                name: name.into(),
                descriptor: desc.into(),
                raw_code_hash: super::jar_analyzer::sha256_hex(code),
            });
        }
    }
    Some((signals, hashes))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(tag: u8, a: u16, b: u16, text: &'static str) -> Entry<'static> {
        Entry { tag, a, b, text }
    }
    #[test]
    fn bounded_class_method_and_class_annotation_together_not_pool_strings() {
        // Structural test doubles only. No executable code or game dependency.
        fn u2(buf: &mut Vec<u8>, n: u16) {
            buf.extend(n.to_be_bytes());
        }
        fn attr(buf: &mut Vec<u8>, id: u16, raw: &[u8]) {
            u2(buf, id);
            buf.extend((raw.len() as u32).to_be_bytes());
            buf.extend(raw);
        }
        let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52];
        let names = [
            "test/Layout",
            "java/lang/Object",
            "example",
            "()Z",
            "Code",
            "RuntimeInvisibleAnnotations",
            "Lorg/spongepowered/asm/mixin/Mixin;",
            "value",
            "Lnet/minecraft/class_746;",
            "Lorg/spongepowered/asm/mixin/injection/Inject;",
            "method",
            "method_20303",
        ];
        u2(&mut bytes, 15);
        for name in names {
            bytes.push(1);
            u2(&mut bytes, name.len() as u16);
            bytes.extend(name.as_bytes());
        }
        bytes.extend([7, 0, 1, 7, 0, 2]);
        for v in [0x21, 13, 14, 0, 0, 1, 1, 3, 4, 2] {
            u2(&mut bytes, v);
        }
        let body = [0, 1, 0, 1, 0, 0, 0, 2, 3, 0xac, 0, 0, 0, 0];
        attr(&mut bytes, 5, &body);
        attr(
            &mut bytes,
            6,
            &[0, 1, 0, 10, 0, 1, 0, 11, b'[', 0, 1, b's', 0, 12],
        );
        let mut no_target = bytes.clone();
        u2(&mut no_target, 0);
        assert!(inspect(&no_target, true).unwrap().0.is_empty());
        u2(&mut bytes, 1);
        attr(
            &mut bytes,
            6,
            &[0, 1, 0, 7, 0, 1, 0, 8, b'[', 0, 1, b'c', 0, 9],
        );
        let (signals, methods) = inspect(&bytes, true).unwrap();
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].id.as_deref(), Some("no_slowdown"));
        assert_eq!(
            methods[0].raw_code_hash,
            super::super::jar_analyzer::sha256_hex(&[3, 0xac])
        );
        for end in 0..bytes.len() {
            assert!(inspect(&bytes[..end], true).is_none());
        }
        let pos = bytes
            .windows(body.len())
            .position(|part| part == body)
            .unwrap();
        bytes[pos + 8] = 4;
        assert!(inspect(&bytes, true).unwrap().0.is_empty());
    }
    #[test]
    fn field_reads_nonzero_writes_and_operand_bytes_are_not_fast_place() {
        let cp = [
            Entry::default(),
            row(1, 0, 0, "net/minecraft/class_310"),
            row(7, 1, 0, ""),
            row(1, 0, 0, "field_1752"),
            row(1, 0, 0, "I"),
            row(12, 3, 4, ""),
            row(9, 2, 5, ""),
        ];
        let hits = |code: &[u8]| operations(code, &cp, "", "").map(|o| o.delay_write_zero);
        assert_eq!(hits(&[3, 0xb4, 0, 6]), Some(false));
        assert_eq!(hits(&[4, 0xb5, 0, 6]), Some(false));
        assert_eq!(hits(&[3, 0xb5, 0, 6]), Some(true));
        assert_eq!(hits(&[3, 0xb5, 0]), None);
        assert_eq!(hits(&[0xb1, 3, 0xb5, 0, 6]), Some(false));
        assert_eq!(hits(&[0x11, 3, 0xb5, 0, 6]), Some(false));
        assert_eq!(
            hits(&[0xab, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 0xb5, 0, 6, 0, 0, 0, 0]),
            Some(false)
        );
        assert_eq!(hits(&[0xc4, 0x84, 3, 0xb5, 0, 6]), Some(false));
        assert!(operations(&[0xaa, 0, 0], &cp, "", "").is_none());
        assert!(inspect(b"not a class", false).is_none());
    }
    #[test]
    fn method_effects_are_scoped_to_the_exact_hook() {
        let mut o = Ops::default();
        let id = |target: &str, hook: &str, ops: &Ops| assess(target, hook, ops).map(|v| v.0);
        assert_eq!(
            id("net/minecraft/class_634", "method_11132", &o),
            Some("packet_hook")
        );
        o.cancel = true;
        assert_eq!(
            id("net/minecraft/class_634", "method_11132", &o),
            Some("anti_knockback")
        );
        assert_eq!(
            id("net/minecraft/class_634", "method_11157", &o),
            Some("server_rotation")
        );
        assert_eq!(
            id("net/minecraft/class_758", "method_3211", &o),
            Some("no_fog")
        );
        assert_eq!(id("example/Hud", "method_11132", &o), None);
        o.ret_zero = true;
        assert_eq!(
            id("net/minecraft/class_746", "method_20303", &o),
            Some("no_slowdown")
        );
        assert_eq!(id("net/minecraft/class_1309", "method_6059", &o), None);
        o.blindness = true;
        assert_eq!(
            id("net/minecraft/class_1309", "method_6059", &o),
            Some("no_blindness")
        );
        o.ret_one = true;
        assert_eq!(
            id("net/minecraft/class_1657", "method_21825", &o),
            Some("safe_walk")
        );
        o.ret_distance = true;
        assert_eq!(
            id("net/minecraft/class_4184", "method_19318", &o),
            Some("camera_clip")
        );
    }
}
