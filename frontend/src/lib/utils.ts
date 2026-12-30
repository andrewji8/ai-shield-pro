import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

// 统一使用 api.ts 中的错误信息提取，避免两份实现逐渐不一致
export { getApiErrorMessage } from "@/lib/api";
