import axios from "axios";
import type { AxiosError } from "axios";

// 开发环境（vite dev）默认连本机后端；生产构建默认走同源，
// 即前端由哪个域名/端口提供（反向代理、Worker 等），API 与 WebSocket 就请求哪里。
const DEFAULT_API_BASE = import.meta.env.DEV ? "http://127.0.0.1:8000" : "";
const DEFAULT_WS_URL = import.meta.env.DEV
  ? "ws://127.0.0.1:8000"
  : typeof window !== "undefined"
  ? `${window.location.protocol === "https:" ? "wss" : "ws"}://${window.location.host}`
  : "";

const API_BASE = import.meta.env.VITE_API_URL || DEFAULT_API_BASE;
const WS_URL = import.meta.env.VITE_WS_URL || DEFAULT_WS_URL;

// 错误信息只做截断，不做 HTML 转义：所有展示位置都是 React 文本节点（自动转义），
// 提前转义会导致页面把 & < > 之类字符原样显示出来（双重转义）。
const MAX_ERROR_LENGTH = 120;

function truncate(value: string): string {
  if (value.length <= MAX_ERROR_LENGTH) return value;
  return value.slice(0, MAX_ERROR_LENGTH) + "...";
}

function extractDetailMessage(error: unknown): string {
  if (error instanceof TypeError) {
    return truncate(error.message);
  }

  const axiosError = error as AxiosError<{ detail?: unknown }>;
  const data = axiosError.response?.data;

  if (data && typeof data === "object") {
    const detail = (data as { detail?: unknown }).detail;
    if (typeof detail === "string") {
      return truncate(detail);
    }
    if (Array.isArray(detail)) {
      const text = detail.map((item) => (typeof item === "string" ? item : JSON.stringify(item))).join("; ");
      return truncate(text);
    }
    if (detail && typeof detail === "object") {
      return truncate(JSON.stringify(detail));
    }
    return truncate(JSON.stringify(data));
  }

  if (axiosError.response) {
    return `请求失败 (HTTP ${axiosError.response.status})`;
  }

  if (error instanceof Error) {
    return truncate(error.message);
  }

  return "请求失败，请稍后重试";
}

export function getApiErrorMessage(error: unknown): string {
  return extractDetailMessage(error);
}

export interface ThreatItem {
  id: string;
  file_id: string;
  name: string;
  type: string;
  severity: string;
  status: string;
  confidence: number;
  version?: number | null;
  yara_matches?: string[] | null;
  sandbox_behavior?: string[] | null;
}

export interface PaginatedThreats {
  total: number;
  limit: number;
  offset: number;
  items: ThreatItem[];
}

export interface ReportExport {
  generated_at: string;
  summary: Record<string, unknown> & {
    total: number;
    by_severity: Record<string, number>;
    by_type: Record<string, number>;
  };
  threats: ThreatItem[];
}

/** safe=良性；threat_detected=检出威胁；not_analyzed=非 PE 文件，未做模型分析 */
export type ScanStatus = "safe" | "threat_detected" | "not_analyzed";

export interface ScanUploadResult {
  status: ScanStatus;
  threat?: ThreatItem;
}

export interface ScanUploadHandlers {
  /** 上传进度 0-100（来自 XHR upload progress） */
  onProgress?: (percent: number) => void;
  /** 文件已全部发出、等待服务端分析/响应 */
  onUploaded?: () => void;
}

interface ActionOptions {
  /** 乐观锁版本号：与记录当前 version 不一致时后端返回 409 */
  version?: number | null;
  signal?: AbortSignal;
}

interface ActionResponse {
  status: string;
  version?: number;
}

function getAccessToken(): string {
  if (typeof window !== "undefined") {
    return localStorage.getItem("access_token") || "";
  }
  return "";
}

const httpClient = axios.create({ baseURL: API_BASE });

httpClient.interceptors.request.use((config) => {
  const token = getAccessToken();
  if (token && !config.headers?.Authorization) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

httpClient.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error.response?.status;
    const url: string = error.config?.url || "";
    if (status === 401 && !url.includes("/auth/login")) {
      if (typeof window !== "undefined") {
        localStorage.removeItem("access_token");
        // 交由 AuthGate 切回登录页，避免跳转到不存在的 /login 路由
        window.dispatchEvent(new Event("auth:unauthorized"));
      }
    }
    const message = extractDetailMessage(error);
    const enhancedError = new Error(message) as Error & { response?: { data?: unknown; status?: number } };
    enhancedError.response = error.response;
    return Promise.reject(enhancedError);
  }
);

// 正常浏览器会在发送请求体期间派发 xhr.upload 的 progress/load 事件；
// 个别代理或运行环境完全不派发上传事件（实测预览浏览器如此）。若只等 load，
// 界面会一直停在“上传中 0%”，直接跳到完成，跳过“分析中”阶段。
// 发送后这段时间内没有任何上传事件且请求未结束，就先进入“分析中”阶段；
// 之后若有真实进度到达，onProgress 会让界面切回“上传中”自纠正。
const NO_UPLOAD_EVENT_FALLBACK_MS = 800;

function threatAction(path: string, id: string, options: ActionOptions = {}) {
  const params = options.version == null ? undefined : { version: options.version };
  return httpClient.request<ActionResponse>({
    url: `/api/threats/${encodeURIComponent(id)}/${path}`,
    method: "POST",
    params,
    signal: options.signal,
  });
}

export const api = {
  login: (username: string, password: string) => {
    const body = new URLSearchParams({ username, password });
    return httpClient.post<{ access_token: string; token_type: string }>("/api/auth/login", body, {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
    });
  },

  getThreats: (params?: { limit?: number; offset?: number }) =>
    httpClient.get<PaginatedThreats>("/api/threats", { params }),

  scanUpload: (file: File, handlers: ScanUploadHandlers = {}) => {
    return new Promise<ScanUploadResult>((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      const formData = new FormData();
      formData.append("file", file);

      const token = getAccessToken();

      let uploadEventSeen = false;
      let finished = false;
      let fallbackTimer = 0;

      const markUploadEvent = () => {
        uploadEventSeen = true;
        window.clearTimeout(fallbackTimer);
      };
      const markFinished = () => {
        finished = true;
        window.clearTimeout(fallbackTimer);
      };

      xhr.upload.addEventListener("progress", (event) => {
        markUploadEvent();
        if (event.lengthComputable && handlers.onProgress) {
          handlers.onProgress(Math.round((event.loaded / event.total) * 100));
        }
      });

      xhr.upload.addEventListener("load", () => {
        markUploadEvent();
        handlers.onUploaded?.();
      });

      xhr.addEventListener("load", () => {
        markFinished();
        let payload: ScanUploadResult = { status: "safe" };
        if (xhr.status === 200 && xhr.responseText) {
          try {
            payload = JSON.parse(xhr.responseText) as ScanUploadResult;
          } catch {
            payload = { status: "safe" };
          }
        }

        if (xhr.status < 200 || xhr.status >= 300) {
          const err = new Error(`HTTP ${xhr.status}`) as Error & { response?: { data?: unknown; status?: number } };
          err.response = { data: payload, status: xhr.status };
          reject(err);
          return;
        }

        resolve(payload);
      });

      xhr.addEventListener("error", () => {
        markFinished();
        reject(new TypeError("网络请求失败"));
      });
      xhr.addEventListener("abort", () => {
        markFinished();
        reject(new Error("上传已取消"));
      });

      xhr.open("POST", `${API_BASE}/api/scan/upload`);
      if (token) {
        xhr.setRequestHeader("Authorization", `Bearer ${token}`);
      }
      xhr.send(formData);
      fallbackTimer = window.setTimeout(() => {
        if (!uploadEventSeen && !finished) {
          handlers.onUploaded?.();
        }
      }, NO_UPLOAD_EVENT_FALLBACK_MS);
    });
  },

  quarantine: (id: string, options?: ActionOptions) => threatAction("quarantine", id, options),
  restore: (id: string, options?: ActionOptions) => threatAction("restore", id, options),
  permanentlyDelete: (id: string, options?: ActionOptions) => threatAction("permanently_delete", id, options),
  clean: (id: string, options?: ActionOptions) => threatAction("clean", id, options),

  exportReport: () => httpClient.get<ReportExport>("/api/reports/export"),
};

export { WS_URL };
