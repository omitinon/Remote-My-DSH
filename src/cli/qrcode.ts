// QR code printing for the CLI (PLAN.md §7: `remote-my-dsh enable` prints the
// token as a QR for phone scanning).
// Uses the `qrcode-terminal` package — a CommonJS module; with esModuleInterop
// the default import resolves to its module.exports object.
import qrcodeTerminal from 'qrcode-terminal';

/**
 * Print `text` as a terminal QR code to stdout.
 * `small: true` renders compact half-block glyphs that need no ANSI color
 * support and stay readable in narrow SSH / Git-Bash / Windows Terminal
 * windows.
 *
 * Fallback plan if the package ever becomes unavailable in a consumer install:
 * just print the plain `text` instead — the QR is a convenience and the caller
 * already prints the token above it.
 */
export function printQr(text: string): void {
  qrcodeTerminal.generate(text, { small: true }, (qr: string) => {
    process.stdout.write(qr + '\n');
  });
}
