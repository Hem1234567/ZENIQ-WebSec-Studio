/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./desktop/renderer/index.html", "./desktop/renderer/src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg0: "rgb(var(--c-bg0) / <alpha-value>)",
        bg1: "rgb(var(--c-bg1) / <alpha-value>)",
        panel: "rgb(var(--c-panel) / <alpha-value>)",
        panel2: "rgb(var(--c-panel2) / <alpha-value>)",
        border: "rgb(var(--c-border) / <alpha-value>)",
        accent: "rgb(var(--c-accent) / <alpha-value>)",
        accent2: "rgb(var(--c-accent2) / <alpha-value>)",
        ink: "rgb(var(--c-text) / <alpha-value>)",
        muted: "rgb(var(--c-muted) / <alpha-value>)",
        ok: "#22C55E",
        warn: "#F59E0B",
        danger: "#EF4444",
        info: "#38BDF8",
      },
      fontFamily: {
        sans: ["Inter", "Segoe UI", "system-ui", "sans-serif"],
        mono: ["Cascadia Code", "Consolas", "JetBrains Mono", "monospace"],
      },
      fontSize: {
        base: ["var(--font-size)", { lineHeight: "1.5" }],
      },
    },
  },
  plugins: [],
};
