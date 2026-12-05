/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        gblue: {
          DEFAULT: '#1A73E8',
          hover: '#1557B0',
          tint: '#E8F0FE',
        },
        ggreen: {
          DEFAULT: '#1E8E3E',
          tint: '#E6F4EA',
        },
        gyellow: {
          DEFAULT: '#F9AB00',
          tint: '#FEF7E0',
        },
        gred: {
          DEFAULT: '#D93025',
          tint: '#FCE8E6',
        },
        gsurface: '#F8F9FA',
        gborder: '#DADCE0',
        gdivider: '#E8EAED',
        gtext: '#202124',
        gmuted: '#5F6368',
      },
      fontFamily: {
        sans: [
          'Google Sans',
          'Inter',
          '-apple-system',
          'BlinkMacSystemFont',
          'PingFang SC',
          'Noto Sans SC',
          'Microsoft YaHei',
          'sans-serif',
        ],
      },
    },
  },
  plugins: [],
};
