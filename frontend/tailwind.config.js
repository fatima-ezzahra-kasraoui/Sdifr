/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      fontFamily: {
        display: ["'Fraunces'", "serif"],
        sans: ["'Inter'", "system-ui", "sans-serif"],
        mono: ["'IBM Plex Mono'", "monospace"],
      },
      colors: {
        ink: {
          950: "#07090D",
          900: "#0B0E14",
          850: "#0F131B",
          800: "#141922",
          700: "#1B212C",
          600: "#252C39",
          500: "#333C4C",
        },
        gold: {
          50: "#FBF6E9",
          100: "#F5E9C6",
          200: "#EBD48F",
          300: "#DEBB5D",
          400: "#CBA043",
          500: "#B8863A",
          600: "#96692C",
        },
        severity: {
          critique: "#E5484D",
          critiqueBg: "#2A1416",
          elevee: "#F0A24F",
          eleveeBg: "#2A1D10",
          moyenne: "#E3C155",
          moyenneBg: "#2A2410",
          faible: "#4CC38A",
          faibleBg: "#0F241A",
        },
      },
      boxShadow: {
        card: "0 1px 0 0 rgba(255,255,255,0.03) inset, 0 20px 40px -20px rgba(0,0,0,0.6)",
        gold: "0 0 0 1px rgba(203,160,67,0.25), 0 8px 24px -8px rgba(203,160,67,0.25)",
      },
      backgroundImage: {
        "radial-fade": "radial-gradient(1200px circle at 20% -10%, rgba(203,160,67,0.08), transparent 40%)",
      },
    },
  },
  plugins: [],
};
