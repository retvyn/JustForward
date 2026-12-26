const SI_UNITS = ["B", "KB", "MB", "GB", "TB", "PB"];
const IEC_UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];

export function formatBytes(bytes: number | string | null | undefined): string {
  const num = Number(bytes);
  if (!Number.isFinite(num) || num === 0) return "0 B";
  const i = Math.max(0, Math.min(SI_UNITS.length - 1, Math.floor(Math.log(Math.abs(num)) / Math.log(1024))));
  return `${parseFloat((num / 1024 ** i).toFixed(i === 0 ? 0 : 2))} ${SI_UNITS[i]}`;
}

export function formatBytesTabular(bytes: number | string | null | undefined): string {
  let size = Math.max(0, Number(bytes) || 0), u = 0;
  if (!Number.isFinite(size) || size <= 0) return "0 B";
  while (size >= 1024 && u < SI_UNITS.length - 1) { size /= 1024; u++; }
  return `${size.toFixed(u === 0 || size >= 100 ? 0 : 2)} ${SI_UNITS[u]}`;
}

export function formatIecBytes(bytes: number | string | null | undefined): string {
  let size = Math.max(0, Number(bytes) || 0), u = 0;
  while (size >= 1024 && u < IEC_UNITS.length - 1) { size /= 1024; u++; }
  return `${size.toFixed(u ? 2 : 0)} ${IEC_UNITS[u]}`;
}

export function formatBytesInGB(bytes: number | string | null | undefined): string {
  const num = Number(bytes);
  return !Number.isFinite(num) || num <= 0 ? "0 GB" : `${parseFloat((num / 1024 ** 3).toFixed(2))} GB`;
}
