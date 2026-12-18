# Starting and setting up catalyst-users locally

How to run catalyst-users' identity provider (Keycloak) on your machine, set
catalyst-users up once, and sign catalyst and Catalyst Studio in through it.
For what each command does in full, see the [README](../README.md); for a
brand-new deployment driven from the UI, see [onboarding.md](onboarding.md).

## What you need

- Docker, running.
- [uv](https://docs.astral.sh/uv/) and Python 3.11 or later.
- A checkout of this repository. The commands below run from its root.
- Port 8080 free on `127.0.0.1`.

## Every time: start the provider

```sh
docker compose up -d
```

This starts Keycloak 26.4.0 on `http://127.0.0.1:8080`. The first time,
it imports the `catalyst` realm from `keycloak/realm-catalyst.json`. Keycloak
takes 30–60 seconds to answer. Wait for the realm:

```sh
until curl -sf http://127.0.0.1:8080/realms/catalyst/.well-known/openid-configuration >/dev/null; do sleep 2; done
docker compose ps        # catalyst-users-keycloak-1 ... Up
```

Then sign catalyst in again if your session has lapsed
([below](#sign-catalyst-in)). A session hook that says
`<you>'s session ... has lapsed` means exactly that.

To stop it, run `docker compose stop`. Users, groups and changes are kept in
`.keycloack/` on the host, so they survive a stop or a
`docker compose up -d --force-recreate`.

## Once per machine: set catalyst-users up

### 1. Install

```sh
uv sync --all-extras
```

### 2. Keep the admin's password in the keychain

The admin is you. They are also the *local system account*: the account
catalyst uses on the machine's behalf. catalyst-users never stores a
password. It stores a command that prints one. On macOS:

```sh
security add-generic-password -s you@catalyst-users -a you -w
# type the password when asked
```

On Linux, use `secret-tool store --label catalyst-users service you@catalyst-users`.

### 3. Run setup

```sh
uv run catalyst-users setup \
  --type keycloak \
  --provider '{"url": "http://localhost:8080", "realm": "catalyst", "definition": "keycloak/realm-catalyst.json"}' \
  --username you \
  --password-command "security find-generic-password -s you@catalyst-users -w"
```

Without options, `setup` asks for each value. What it does depends on the
provider:

| The provider | What setup does |
| --- | --- |
| not running | Writes the settings unchecked and fails. Start it, then run `setup --force`. |
| running, no `catalyst` realm | Creates the realm. It asks for Keycloak's server admin (`admin` / `dev-only-admin-password` in `compose.yaml`, used once and never stored) and for your email and names. Then it creates you in `/catalyst-admins` and signs you in. |
| running, realm present (the usual case with compose) | Signs you in, nothing else. |

The settings go to `~/.catalyst/users/IAM/settings.json`, which holds no
secret. `--force` replaces settings that already exist.

### 4. Make yourself the realm's admin

Compose imports the realm with no person in it. To create yourself in it and
add yourself to `catalyst-admins`, using the password from the keychain item
of step 2:

```sh
uv run python keycloak/set_admin.py --service you@catalyst-users --email you@example.com
```

Add `--sole-admin` to remove the group's other members (they are kept as
users, not deleted).

### 5. Give catalyst its roles

```sh
uv run catalyst-users roles provision keycloak/catalyst-roles.json
```

This writes catalyst's roles and their grants into the realm. It only adds;
it never deletes.

### 6. Check

```sh
uv run catalyst-users whoami --system   # the system account: you, your groups, roles and grants
uv run catalyst-users providers         # keycloak, built in
```

## Per deployment: a criterion and its admins

A catalyst-admin creates each criterion's group and names its first admin:

```sh
uv run catalyst-users criteria add <project-name> --admin you
uv run catalyst-users criteria admins <project-name>
```

## Sign catalyst in

catalyst reaches people through catalyst-users. In a project that has a
`catalyst.toml`, the first time:

```sh
catalyst identity configure --provider keycloak --issuer http://localhost:8080/realms/catalyst
```

Then, whenever your session has expired:

```sh
catalyst identity login     # shows a link and a code; approve in the browser
catalyst identity status    # logged in, and confirmed by the provider
catalyst identity whoami    # your userid, groups, roles and grants
```

`catalyst identity login --password` asks for your username and password
instead of using the browser.

While nobody is signed in, catalyst signs its journal entries as the system
account and says so at the start of each session.

## Catalyst Studio (VS Code)

The extension calls the `catalyst-users` command (setting `catalyst.iam.command`,
default `catalyst-users`). It must be on your `PATH`, or set the setting to
its full path, for example `uv run --project /path/to/catalyst-users catalyst-users`.

The **Instances** view shows nothing until someone is logged in. Use its
**Log In to catalyst-users** link, or the login button on top of the **Users**
panel.

## When something goes wrong

| Symptom | What to do |
| --- | --- |
| `session expired — run catalyst identity login` | Start the provider if it is down, then `catalyst identity login`. |
| `curl` never answers / `docker compose ps` shows nothing | Check that Docker is running, then look at `docker compose logs keycloak`. |
| Port 8080 already in use | Stop what holds it (`lsof -i :8080`), or change the host port in `compose.yaml` and every URL above. |
| `setup` failed because the provider was down | Start it, then run `uv run catalyst-users setup --force`. |
| A client was added to the realm file after the realm was created | `uv run python keycloak/sync_clients.py`: it adds what is missing and changes nothing else. |
| You want a fresh realm | `docker compose down`, delete `.keycloack/`, `docker compose up -d`, then redo steps 3–5. Every user and change in the old realm is lost. |
