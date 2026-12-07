import type { Config } from "tailwindcss";
const config: Config = {
  darkMode: "class",
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        emeraldBrand: "#064E3B",
        goldBrand: "#C59B27",
      },
    },
  },
  plugins: [],
};
export default config;
