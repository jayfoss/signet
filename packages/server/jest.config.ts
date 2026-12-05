/* eslint-disable */
module.exports = {
  displayName: 'server',
  testEnvironment: 'node',
  setupFilesAfterEnv: ['<rootDir>/../../jest.setup.ts'],
  transform: {
    '^.+\\.ts$': ['ts-jest', { tsconfig: '<rootDir>/tsconfig.spec.json' }],
    // @noble/post-quantum ships ES modules only, so jest transpiles it to CommonJS.
    '^.+\\.js$': ['ts-jest', { tsconfig: { allowJs: true, module: 'commonjs', target: 'es2022' } }],
  },
  transformIgnorePatterns: ['/node_modules/(?!.*@noble)'],
  moduleFileExtensions: ['ts', 'js'],
  moduleNameMapper: {
    '^@signet/lib$': '<rootDir>/../lib/src/index.ts',
    '^@signet/server/(.*)$': '<rootDir>/../server/src/$1',
  },
  testMatch: ['<rootDir>/src/**/__tests__/**/*.test.ts'],
  coverageDirectory: '../../coverage/server',
};
