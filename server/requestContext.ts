import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";

type RequestContextStore = { requestId: string };
const requestContextStorage = new AsyncLocalStorage<RequestContextStore>();
const SAFE_REQUEST_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;

export function resolveRequestId(raw: unknown): string {
  const s = String(Array.isArray(raw) ? raw[0] : raw ?? "").trim();
  if (SAFE_REQUEST_ID_RE.test(s)) return s;
  return crypto.randomUUID();
}

export function getCurrentRequestId(): string | undefined {
  return requestContextStorage.getStore()?.requestId;
}

export function runWithRequestContext<T>(requestId: string, fn: () => T): T {
  return requestContextStorage.run({ requestId }, fn);
}

export function requestIdMiddleware(req: Request, res: Response, next: NextFunction) {
  const requestId = resolveRequestId(req.headers["x-request-id"]);
  res.setHeader("X-Request-Id", requestId);
  requestContextStorage.run({ requestId }, () => next());
}
