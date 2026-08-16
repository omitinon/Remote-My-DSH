// Type declarations for the `qrcode-terminal` package (no @types exists).
// API verified against v0.12.0 (node_modules/qrcode-terminal/lib/main.js).
// The module is CommonJS; with esModuleInterop the default import is its
// module.exports object ({ generate, setErrorLevel, error }).
declare module 'qrcode-terminal' {
  export interface QrOptions {
    /** Compact half-block rendering; no ANSI color dependency (recommended). */
    small?: boolean;
  }

  export function generate(text: string, cb?: (qr: string) => void): void;
  export function generate(text: string, opts: QrOptions, cb?: (qr: string) => void): void;

  export function setErrorLevel(level: 'L' | 'M' | 'Q' | 'H'): void;

  const qrcodeTerminal: {
    generate: typeof generate;
    setErrorLevel: typeof setErrorLevel;
    /** Current error correction level ('L' default). */
    error: string;
  };
  export default qrcodeTerminal;
}
