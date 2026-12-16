# Azure Key Vault Encryption Wrapper

[![Application envelope encryption — illustrated overview](docs/diagrams/architecture.png)](docs/diagrams/architecture.svg)

[Editable draw.io diagram](docs/diagrams/architecture.drawio)

## Business problem

Payroll and onboarding values can remain in database backups long after a deployment. Staff need to protect each sensitive field and still recover older records after a key change.

## Try it locally

Use Node.js 22.23.2 or later. From a terminal, run:

```bash
git clone https://github.com/truthofsource/azure-envelope-encryption.git
cd azure-envelope-encryption
npm run test:source
```

Thirteen source tests passed. The local suite covers field and bank-detail handling and key identifiers. Running it requires no Azure key or employee record.

## How it works

Encrypt the field before writing it to SQL. Keep the key version with the encrypted record and bind the ciphertext to its expected context so copying it to the wrong field cannot silently produce a usable value.

## Operating considerations

Before retiring a key version, verify that retained records and backups that depend on it can still be decrypted. A successful database restore alone cannot establish that.

[Build from scratch](docs/BUILD-YOUR-OWN.md) · [Encryption and key-version checks](docs/COMMANDS.md) · [Validation record](docs/VALIDATION.md)
