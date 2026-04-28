# virsh-send

Small CLI tool to send text or key-like input to a libvirt domain through `virDomainSendKey`.

## Features

- `--secret` reads input with no echo
- default prompt reads input with echo
- `--edit` opens `$EDITOR` and sends the resulting text
- `--layout qwerty|azerty`
- `--enter` sends an extra Enter after the text
- direct libvirt API usage instead of `virsh send-key`

## Requirements

- Python 3
- libvirt
- access to the target libvirt URI

## Examples

Prompt with echo:

```bash
./virsh_send.py myvm
```

Prompt with no echo:

```bash
./virsh_send.py myvm --secret
```

Open an editor and send the resulting text:

```bash
./virsh_send.py myvm --edit
```

AZERTY guest layout with a final Enter:

```bash
./virsh_send.py myvm --layout azerty --enter
```

## Notes

- `--unsafe-argv` exposes the text in the process command line for the full lifetime of the process.
- `--edit` may leave traces depending on the editor and filesystem configuration.
