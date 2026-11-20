import { defineConfig } from 'vitest/config'

// The real-database tests: run with `npm run test:db` (scripts/db-test.sh starts the database).
export default defineConfig({
  test: {
    environment: 'node',
    include: ['test/**/*.db.test.ts'],
    testTimeout: 20000,
  },
})
