import type { PaginationMeta } from "./pagination.type";

export interface ApiErrorDetail {
  field?: string;
  message: string;
  code?: string;
}

export interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  message?: string;
  code?: string;
  meta?: PaginationMeta;
  errors?: ApiErrorDetail[];
}
