# Localsend cli tool

Localsend 非常好用，不过有时候在电脑上不想点开。
直接在终端 `send somefile.xxx` 吧。

Localsend is very useful, but sometimes
I don't want open it on my computer.
Just run `send somefile.xxx` directly in terminal.

## Usage/用法

```bash
# Send one or more files; choose a discovered device if there are several
send asdf.pdf
send photo.jpg notes.txt

# Receive files into the current directory; each incoming transfer asks for confirmation
send -r

# Configure discovery / identity
send --alias "My laptop" --port 53318 --wait 10 asdf.pdf

# Send directly to a known receiver without discovery
send --target 127.0.0.1:53317 asdf.pdf
```

The sender searches for nearby LocalSend devices for five seconds by default. Use
`--pin PIN` when the receiving device requires a PIN. The default local HTTP and
multicast UDP port is `53317`; use `--port` if it is already occupied. Run
`send --help` for all options.

For a local two-process test, start `send -r --port 53317` in the destination
directory in one terminal. In another terminal, run
`send --target 127.0.0.1:53317 FILE`. Confirm the incoming transfer in the
receiver terminal.
