// ESLint flat config: core + typescript-eslint recommended. Prettier owns
// formatting, so eslint-config-prettier stays last to disable the
// conflicting formatting rules (typescript-eslint.io, "What About Formatting?").
import eslint from '@eslint/js'
import tseslint from 'typescript-eslint'
import eslintConfigPrettier from 'eslint-config-prettier'
import globals from 'globals'

export default tseslint.config(
  {
    // Generated file and build output are not linted.
    ignores: ['dist/**', 'node_modules/**', 'src/docs-integrations.ts'],
  },
  eslint.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['**/*.mjs'],
    languageOptions: {
      globals: globals.node,
    },
  },
  {
    // Plain browser script, served unbundled (see the header comment in the file).
    files: ['public/**/*.js'],
    languageOptions: {
      globals: globals.browser,
    },
  },
  eslintConfigPrettier,
)
