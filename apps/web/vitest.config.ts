import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    // theme.test.ts reads styles.css?raw for contrast ratios.
    css: true,
    environment: 'jsdom',
    include: ['src/**/*.test.ts'],
  },
})
