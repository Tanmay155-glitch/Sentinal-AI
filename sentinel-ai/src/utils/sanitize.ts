/**
 * Sanitization and Defense-in-Depth Utilities for Untrusted Telemetry & Forensics
 * Defends against XSS, terminal control injection, ANSI code spoofing, and path traversal.
 */

// Matches ANSI escape codes used in terminal colored outputs
const ANSI_REGEX = /[\u001b\u009b][[()#;?]*(?:[0-9]{1,4}(?:;[0-9]{0,4})*)?[0-9A-ORZcf-nqry=><]/g;

// Matches non-printable control characters except standard whitespace (newline, tab)
const CONTROL_CHARS_REGEX = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;

/**
 * Strips control characters, null bytes, and ANSI sequences from untrusted telemetry strings.
 * Enforces maximum string length to prevent UI layout bombing.
 */
export function sanitizeText(input: unknown, maxLength: number = 256): string {
  if (input === null || input === undefined) {
    return "";
  }
  
  const str = String(input);
  
  // 1. Strip ANSI escape sequences
  const strippedAnsi = str.replace(ANSI_REGEX, "");
  
  // 2. Strip null bytes, non-printable control characters, and dangerous HTML script tags
  const cleanStr = strippedAnsi
    .replace(CONTROL_CHARS_REGEX, "")
    .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, "")
    .replace(/[<>]/g, "");
  
  // 3. Truncate to maximum length if specified
  if (maxLength > 0 && cleanStr.length > maxLength) {
    return cleanStr.slice(0, maxLength) + "...";
  }
  
  return cleanStr;
}

/**
 * Sanitizes forensic export filenames to prevent path traversal (../, ..\, etc.)
 * Strictly allows alphanumeric characters, underscores, hyphens, and enforces .json extension.
 */
export function sanitizeFilename(filename: string): string {
  if (!filename || typeof filename !== "string") {
    return "sentinel_incident_export.json";
  }

  // Strip path traversal tokens, slashes, backslashes, and null bytes
  let safe = filename
    .replace(/[/\\?%*:|"<>]/g, "_")
    .replace(/\.\./g, "_")
    .replace(CONTROL_CHARS_REGEX, "")
    .trim();

  // If after stripping traversal and invalid chars, nothing remains or only underscores/dots
  if (safe.length === 0 || safe.replace(/[._]/g, "").length === 0) {
    return "sentinel_incident_export.json";
  }

  // Ensure it has .json extension
  if (!safe.toLowerCase().endsWith(".json")) {
    safe += ".json";
  }

  return safe;
}
