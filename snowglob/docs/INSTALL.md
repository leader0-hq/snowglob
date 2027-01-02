# Installing snowglob

From nothing to a first command in a machine, then snowglob as a service or a container.

**You need** a Linux host with an x86-64 processor, a kernel with Landlock (5.13 or later; which ones we tried is in
[LIMITS.md](LIMITS.md#hosts)), 2 GB of memory and a few GB of disk. No KVM, no root, no container engine. There is no version for ARM.

**Whose code may run in it:** your own, not strangers'. Why: [LIMITS.md](LIMITS.md#whose-code).

| You want | go to |
|---|---|
| to try it | [Get the archive](#get-the-archive), then [Try it](#try-it-as-an-ordinary-user) |
| a server that stays | [As a service](#as-a-service), [As a container](#as-a-container) |
| `pip install` and `git clone` in a machine | [Machines that may reach the internet](#machines-that-may-reach-the-internet) |
| your own image or registry | [Images](#images) |
| to know why it doesn't start | [When it does not start](#when-it-does-not-start) |

## Get the archive

If you read this as the README of an unpacked archive, you have it already. Otherwise build it: no release is published yet. You need git, [rustup](https://rustup.rs),
Python 3 and a C compiler for musl; rustup fetches the Rust version and the target that `rust-toolchain.toml` names.

```sh
sudo apt-get install musl-tools python3                       # Debian, Ubuntu; elsewhere the package that has musl-gcc
git clone https://github.com/leader0-hq/snowglob
cd snowglob/snowglob
packaging/release.sh --quick                                  # without --quick fully optimised, and slower to build
cd target/dist
```

`target/dist` then holds the archive, a Debian package, a container image and `SHA256SUMS`. The program in them is static: it needs no library of the host.

Only the program, for this host: `cargo build --release --bin snowglob` leaves it in `target/release/snowglob`.

## Try it, as an ordinary user

**Don't start snowglob as root.** It gives up root's rights before a guest runs, and its data directory then has to belong to root; but a user of its own leaves
less to lose if there is a fault in snowglob. The service, the package and the image below have one. By hand: `setpriv --reuid UID --regid GID --clear-groups snowglob
serve ...`. Only `--network-user`, which gives the process that connects a user besides snowglob's, needs a start as root.

In the directory with the archive and `SHA256SUMS`:

<!-- try: start -->
```sh
sha256sum -c SHA256SUMS --ignore-missing
tar xzf snowglob-*-x86_64-linux.tar.gz
cd snowglob-*-x86_64-linux
./snowglob check                                              # what this host lacks, if anything
./snowglob serve --console                                    # --console: the web console too, not only the API
```

The first start fetches `python:3.12-alpine` from Docker Hub and shows an admin token and an API key on a terminal. With a
pipe or a file as stdout (the journal, `docker logs`, `> log`) it shows neither: it writes them to `initial-keys` in the data
directory, mode 0600 and owned by the user of the server, and prints that path. Delete the file once you have kept the keys.
Wait for `template default is ready`. No access to Docker Hub? See [Images](#images). Then, in a second terminal:

<!-- try: first -->
```sh
cd snowglob-*-x86_64-linux
export SNOWGLOB_API_KEY=$(./snowglob keys manager me | head -n 1)     # or the key the server showed
./snowglob exec 'uname -a; python3 --version'                 # in a machine that is thrown away
./snowglob exec -s demo 'echo hello > f'                      # in one named demo, which stays
./snowglob exec -s demo 'cat f'
```

From Python 3.9 or later, with the copying that snowglob is for. On Debian and Ubuntu, install `python3-venv` first (`sudo apt-get install python3-venv`); the base images have no `python3` at all, so install that too.

<!-- try: python -->
```sh
python3 -m venv ~/snowglob-venv
~/snowglob-venv/bin/pip install python/snowglob_sdk-*.whl
~/snowglob-venv/bin/python - <<'PY'
from snowglob import Snowglob
with Snowglob() as snowglob, snowglob.machine() as m:
    m.exec("echo prepared > state").check()
    with m.fork(3) as copies:
        print(copies.run(["cat state", "echo changed > state; cat state", "ls"]))
    print(m.exec("cat state").output)
PY
```

Your machines are in `~/.local/share/snowglob` and survive a restart of the server. Ctrl-C stops it.

**An agent**, with a scripted model in the place of yours: tools that run in a machine, and a bad step that is undone.

<!-- try: agent -->
```sh
~/snowglob-venv/bin/python examples/agent.py
```

**A test suite with Postgres**, in which each test gets a running server of its own: a copy of one that was prepared once.

<!-- try: tests -->
```sh
~/snowglob-venv/bin/pip install pytest 'psycopg[binary]'
~/snowglob-venv/bin/pytest -v examples/postgres_tests
```

`conftest.py` there is what you would take over. An agent that speaks MCP: `python/snowglob_mcp-*.whl`. The web console is at the
address the server prints, as it was started with `--console`; sign in with the admin token. Without the option there is none.

## As a service

On Debian and Ubuntu:

<!-- try: deb -->
```sh
sudo apt-get install ./snowglob-*-x86_64-linux.deb
sudo systemctl enable --now snowglob
sudo journalctl -u snowglob -o cat                            # whether the template is ready; no keys in it
```

The first keys are in `/var/lib/snowglob/initial-keys` (mode 0600, user `snowglob`): `sudo cat` it, and delete it once they are kept.

Elsewhere, from the unpacked archive:

<!-- try: unit -->
```sh
sudo install -m 755 snowglob /usr/bin/
sudo install -Dm 644 systemd/snowglob.sysusers.conf /usr/lib/sysusers.d/snowglob.conf
sudo systemd-sysusers snowglob.conf
sudo install -Dm 644 systemd/snowglob.service /etc/systemd/system/snowglob.service
sudo systemctl daemon-reload
sudo systemctl enable --now snowglob
```

The service runs as the user `snowglob` without capabilities, listens on 127.0.0.1:8787 and writes only to `/var/lib/snowglob`. Other
commands find that directory with `--data`, as this user:

<!-- try: service -->
```sh
sudo -u snowglob snowglob keys manager me --data /var/lib/snowglob
```

Options go into `sudo systemctl edit snowglob`. Clear `ExecStart=` first, then give it with the options; set `MemoryMax=` for the host.

## As a container

<!-- try: image -->
```sh
docker load -i snowglob-*-x86_64-linux.image.tar
docker run -d --name snowglob --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v snowglob:/data -p 127.0.0.1:8787:8787 snowglob:0.1.0
docker logs snowglob                                          # whether the template is ready; no keys in it
docker cp snowglob:/data/initial-keys - | tar -xO             # the first keys (mode 0600, uid 65532): the image has no cat
```

Don't give it `-t`: with a terminal the first start shows the keys there, and `docker logs` keeps them.

In the container the server listens on `0.0.0.0`, so the web console needs the address that browsers use:
`serve --listen 0.0.0.0:8787 --data /data --console --public-url http://127.0.0.1:8787` after the image's name (without `--public-url` it
refuses to start; [OPERATING.md](OPERATING.md#the-web-console)).

The image holds the static program, its licences and SBOM, and nothing else; it runs as uid 65532. A bind-mounted
`/data` must be writable by that user. Other commands: `docker exec snowglob snowglob keys manager me --data /data`.

**Keys printed by an earlier version:** before this version, the first start printed the admin token and the API key to
stdout, which the journal, `docker logs` and any pipe keep. On an install started by an earlier version, replace those
keys: `snowglob keys list` names them (`admin` and `first run`), `snowglob keys revoke ID` ends one, `snowglob keys admin LABEL`
makes a new admin token and `snowglob keys manager LABEL` a new key that may manage, as the first one could.

## Machines that may reach the internet

**Experimental.** A machine reaches nothing outside, so `pip install` or `git clone` fail in it, until two have agreed. You write down what is allowed, `rules.json`:

```json
{"allow": [{"preset": "pypi"}, {"preset": "npm"}, {"preset": "github"}, {"host": "api.example.com"}]}
```

and start with `snowglob serve --network rules.json`. A client then asks for what it needs of that:

```python
with snowglob.machine(network={"allow": [{"preset": "pypi"}]}) as m:
    m.exec("pip install -q requests", timeout=120, check=True)
```

* As a service: the file goes to `/etc/snowglob-network.json`, readable by the user `snowglob`; add `--network /etc/snowglob-network.json` to `ExecStart=`.
* In the container: `-v ./rules.json:/rules.json:ro -v snowglob-network:/data.network`, and the whole command after the image's name:
  `serve --listen 0.0.0.0:8787 --data /data --network /rules.json`. The file keeps its owner in the container, and is taken only
  from root or the image's user (65532), and only if its group and others may not change it: first `chmod 644 rules.json && sudo chown root: rules.json`.
  With rootless Docker or Podman your own user is root in the container, so your own file is taken as it is.
* Private addresses, plain connections, limits, secrets that a machine uses without seeing them, and the log: [NETWORK.md](NETWORK.md).

## Images

snowglob runs linux/amd64 images of any registry. Give `--image` to `snowglob serve` for the default template, or make
templates over the API.

**An image without a registry**, one that you built yourself for instance:

<!-- try: load -->
```sh
docker save myteam/app:1 | ./snowglob image load -            # or: ./snowglob image load app.tar
./snowglob serve --image local:myteam/app:1
```

* Everywhere an image is asked for its name is `local:` and the name it had in Docker. `snowglob image list` shows them, `snowglob image rm local:myteam/app:1` removes one;
  machines that were made from it go on.
* It works beside a running server. Templates over the API take these names too.
* `docker save`, `podman save` and OCI layouts, compressed or not. Not `docker export`: that has the files, but not what to start and with which variables.
* Only `linux/amd64` images run. One that has no variant for it, such as an image for arm64 alone, doesn't.
* If Docker Hub has no public image of that name, snowglob says "no such repository, or it needs credentials": look at the name and the tag first.
* With `--data` as everywhere. As a service: `docker save myteam/app:1 | sudo -u snowglob snowglob image load - --data /var/lib/snowglob`. In a container:
  `docker save myteam/app:1 | docker exec -i snowglob snowglob image load - --data /data`. With `--multi` also `--tenant NAME`: customers don't see each other's.
* **Large images:** up to 32 GiB unpacked (4 GiB with `--multi` or `--demo`, `--image-mib` allows more). A template over the API takes 2 GiB unless it says more:
  `"size_mib": 8192`. While a template is made it needs twice the unpacked size and the layers on the disk of the data directory.

**A registry of your own** is named once, by whoever runs the server. Until then snowglob refuses to visit private addresses,
because clients choose the images. Only the hosts you add may be at such addresses: where a registry sends a pull, to its
blobs or its token server, is judged as any other place, unless you add that host too. The password or token comes from
standard input:

<!-- try: registry -->
```sh
./snowglob registry add registry.example.com --user robot
./snowglob serve --image registry.example.com/team/python:1
```

* It counts for every image of this registry from then on, also without a restart, for every client with a key.
* The login is in `registries.json` in the data directory, in clear text and readable for this user only. Use a token that can only pull.
* Without `--user` for a registry that wants no login. `--plain-http` for one without TLS, which sends the login in clear text.
* A certificate of your own authority has to be in the host's store, or in the file that `SSL_CERT_FILE` names. A certificate signed by itself is refused.
* `snowglob registry add docker.io --user NAME` gets you Docker Hub's limits for signed-in users.
* As a service and in a container, add `--data` as above.

**Docker Hub limits anonymous pulls** by address. `SNOWGLOB_DOCKER_MIRROR=mirror.gcr.io` in the environment of the server takes its
public images from a mirror; one on a private address has to be added as above.

**Behind a proxy** set `HTTPS_PROXY` and `NO_PROXY` for the server. They hold for images that are fetched over HTTPS, also by the
confined process that fetches them, which is given the proxy's login, too, if the address has one. A SOCKS proxy is not supported.

* The server looks up every host that an image comes from: the registry, its token server and where its blobs lie. One at a private
  address is refused.
* Where only the proxy can look up names of the internet, nobody has checked such a name. Then the server takes by name the well-known
  registries, your mirror and what you added with `snowglob registry add`, but not the other hosts that these send it to. Most send it
  to some (Docker Hub to `auth.docker.io` for a token), so the image is refused, and the error names the host.
* If the proxy itself refuses private addresses, say so with `SNOWGLOB_PROXY_GUARDS=1` in the server's environment. Then those hosts are
  taken too. Don't set it for a proxy that would connect to your own network.

## When it does not start

| you see | do |
|---|---|
| `template default failed: ...` | the reason follows. The server goes on; repair it and restart, or make another template |
| `cannot listen on ...` | something else has the port: `--listen 127.0.0.1:8790`, and `SNOWGLOB_URL` for clients |
| `... is in use by another snowglob` | one server for each data directory: `--data DIR` for a second one |
| `this host cannot run it`, or something about Landlock | `snowglob check` names what is missing and what to do. `--allow-no-landlock` runs with one wall less |
| `template 'default' is still building` | wait for `template default is ready` |
| the old image, although you gave `--image` | it counts for a new data directory only. Make a template of the other image ([HTTP_API.md](HTTP_API.md)), or use another `--data` |
| few confined processes at the start | raise the limit for open files (`ulimit -Hn`, `LimitNOFILE=`) to 20,000 or more |
