export type ScanStage =
  | 'preparing'
  | 'scanning_processes'
  | 'scanning_files'
  | 'analyzing_jars'
  | 'scanning_forensics'
  | 'uploading'
  | 'completed'
  | 'error';

export interface ScanProgressEvent {
  stage: ScanStage;
  stageLabel: string;
  percent: number;
  currentItem?: string;
  isAdmin: boolean;
  error?: string;
  reportUrl?: string;
  verdict?: string;
  riskScore?: number;
}

export interface BootstrapInfo {
  hasSession: boolean;
  sessionCode: string;
  apiBaseUrl: string;
  githubUrl: string;
  isAdmin: boolean;
  fromTrailer: boolean;
  selfDeleteEnabled: boolean;
}

export interface StartManualScanPayload {
  code: string;
  apiBaseUrl: string;
}
