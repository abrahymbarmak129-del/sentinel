/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        base: '#0a0e14',
        surface: '#0f1620',
        elevated: '#141d2b',
        'border-subtle': '#1e2a3a',
        'border-default': '#283649',
        primary: {
          DEFAULT: '#00d4ff',
          50: '#e6fbff',
          100: '#ccf7ff',
          200: '#99efff',
          300: '#66e7ff',
          400: '#33dfff',
          500: '#00d4ff',
          600: '#00aacc',
          700: '#008099',
          800: '#005766',
          900: '#003b4d',
        },
        accent: {
          teal: '#14b8a6',
          blue: '#3b82f6',
        },
        success: '#10b981',
        warning: '#f59e0b',
        error: '#ef4444',
        critical: '#dc2626',
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'monospace'],
      },
      animation: {
        'fade-in': 'fade-in 0.3s ease-out',
        'slide-right': 'slide-right 0.25s ease-out',
        'pulse-slow': 'pulse-slow 2.5s cubic-bezier(0.4, 0, 0.6, 1) infinite',
      },
    },
  },
  plugins: [],
};
