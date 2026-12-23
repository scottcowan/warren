# Changelog

Image releases, newest first. Written by scripts/release.py.

## warren-server 1.10.1 (2026-12-23)

- build(deps): bump the python group across 1 directory with 2 updates (#119) (937adaa)
- build(deps): bump opentelemetry-api (#127) (50e1f72)

## warren-docker-dev-base 1.2.1 (2026-12-23)

- build(deps): bump the docker group across 2 directories with 2 updates (#115) (ddb9b96)
- build(deps): bump cross-spawn and @earendil-works/pi-coding-agent (#126) (9b79186)

## warren-ecs-dev-base 1.3.1 (2026-12-23)

- build(deps): bump ws (#120) (6698c2b)

## warren-server 1.10.0 (2026-11-13)

- feat(server): token scopes (full/ui-read/ui-act), child limits, lineage revoke (#100) (9bbc88a)
- build(deps): bump typer from 0.28.0 to 0.29.0 in the python group (#104) (b6adea0)
- build(deps): update moto[dynamodb,secretsmanager] requirement (#105) (39f8b34)

## warren-docker-dev-base 1.2.0 (2026-11-13)

- feat(docker-dev-base): build on warren-docker-base 1.2.0 (#88) (92ae174)

## warren-server 1.9.1 (2026-11-13)

- fix(server): DynamoDB launch attempt keeps an empty generation so a first-provision retry round-trips (#106) (f48b99d)

## warren-server 1.9.0 (2026-11-10)

- fix(cli): state migration atomicity, ssh key collisions, ECS id validation (#98) (2487b07)
- Bound GET /workspaces (limit/cursor) and the /events stream (#97) (974dcbc)
- fix(server): re-verify EBS/seed ownership tags before every delete or restore; runs 404 for other owners (#94) (c9b5ef5)
- fix(server): round 2 security fixes (secret-name denylist, stable server_id) (#96) (f021505)
- fix: pasta detection fails closed; sshd drop-in Include last (#93) (393a9cb)
- feat(proxy): http mapping kind with hardened gateway; tcp hardening (#91) (8c841b4)
- fix(notify): pin owner webhook destination to the validated IP; anchor name/id regexes with fullmatch (#90) (6c59b57)

## warren-docker-base 1.2.1 (2026-11-10)

- fix(notify): pin owner webhook destination to the validated IP; anchor name/id regexes with fullmatch (#90) (6c59b57)

## warren-docker-ssh-base 0.2.1 (2026-11-10)

- fix: pasta detection fails closed; sshd drop-in Include last (#93) (393a9cb)

## warren-ecs-base 1.5.1 (2026-11-10)

- fix(server): round 2 security fixes (secret-name denylist, stable server_id) (#96) (f021505)
- fix(notify): pin owner webhook destination to the validated IP; anchor name/id regexes with fullmatch (#90) (6c59b57)

## warren-ecs-ssh-base 0.1.1 (2026-11-10)

- fix: pasta detection fails closed; sshd drop-in Include last (#93) (393a9cb)

## warren-server 1.8.0 (2026-11-10)

- feat(docker-base): run the workload as warren (uid 1000) after a root phase (#87) (80bb9d0)
- fix(server): refuse to start on rootless podman with pasta unless WARREN_PODMAN_ALLOW_PASTA (#86) (0714baa)
- build(deps): bump the python group across 1 directory with 2 updates (#83) (55de2bc)

## warren-docker-base 1.2.0 (2026-11-10)

- feat(docker-base): run the workload as warren (uid 1000) after a root phase (#87) (80bb9d0)

## warren-docker-ssh-base 0.2.0 (2026-11-10)

- feat(docker-base): run the workload as warren (uid 1000) after a root phase (#87) (80bb9d0)
- chore: pin docker-ssh-base, ecs-agent-base stub and T3 example to the published images (#84) (edbdeb9)

## warren-server 1.7.0 (2026-11-09)

- feat: release train: proxy fix, keep-id, template ports, podman proxy, git write tokens, notifications, headless runs, SSH images, harness modes, DynamoDB/Secrets Manager backend, dependabot (#81) (e0e9d94)
- fix(server): warn when rootless podman 5.x runs pasta under AppArmor; podman-host runbook binds 0.0.0.0 in-container (#65) (3bff93b)
- feat(ecs-base)!: Debian bookworm-slim as warren-ecs-base 2.0.0 (and dev-base) (#64) (36b1a1f)

## warren-docker-base 1.1.0 (2026-11-09)

- feat: release train: proxy fix, keep-id, template ports, podman proxy, git write tokens, notifications, headless runs, SSH images, harness modes, DynamoDB/Secrets Manager backend, dependabot (#81) (e0e9d94)

## warren-docker-dev-base 1.1.0 (2026-11-09)

- feat: release train: proxy fix, keep-id, template ports, podman proxy, git write tokens, notifications, headless runs, SSH images, harness modes, DynamoDB/Secrets Manager backend, dependabot (#81) (e0e9d94)
- chore: bump pinned harness/host-key versions (AI6) (#43) (f46fbe8)

## warren-docker-ssh-base 0.1.0 (2026-11-09)

- feat: release train: proxy fix, keep-id, template ports, podman proxy, git write tokens, notifications, headless runs, SSH images, harness modes, DynamoDB/Secrets Manager backend, dependabot (#81) (e0e9d94)

## warren-ecs-base 1.5.0 (2026-11-09)

- feat: release train: proxy fix, keep-id, template ports, podman proxy, git write tokens, notifications, headless runs, SSH images, harness modes, DynamoDB/Secrets Manager backend, dependabot (#81) (e0e9d94)
- feat(ecs-base)!: Debian bookworm-slim as warren-ecs-base 2.0.0 (and dev-base) (#64) (36b1a1f)
- fix(ecs-base): make /etc/warren traversable so the workspace user gets the banner and harness hooks (#61) (88703fd)

## warren-ecs-dev-base 1.3.0 (2026-11-09)

- feat: release train: proxy fix, keep-id, template ports, podman proxy, git write tokens, notifications, headless runs, SSH images, harness modes, DynamoDB/Secrets Manager backend, dependabot (#81) (e0e9d94)
- feat(ecs-base)!: Debian bookworm-slim as warren-ecs-base 2.0.0 (and dev-base) (#64) (36b1a1f)
- chore: bump pinned harness/host-key versions (AI6) (#43) (f46fbe8)

## warren-ecs-ssh-base 0.1.0 (2026-11-09)

- feat: release train: proxy fix, keep-id, template ports, podman proxy, git write tokens, notifications, headless runs, SSH images, harness modes, DynamoDB/Secrets Manager backend, dependabot (#81) (e0e9d94)

## warren-server 1.6.0 (2026-10-30)

- build(deps): bump pytest-asyncio from 1.4.0 to 1.4.1 in the python group (#52) (b0b67f7)
- feat(ecs): per-owner EBS bare-repo seed snapshots (WARREN_ECS_EBS_BARE_SEEDS) (#57) (b001625)
- feat: EBS workspace storage for ECS (WARREN_ECS_WORKSPACE_STORAGE / template ecs_storage) (#48) (293ba53)
- fix: warn on zero-template projects at load, reject at write (#54) (a19781c)
- feat: per-user ECS storage and network isolation (WARREN_ECS_OWNER_STORAGE) (#46) (3cf23fa)
- feat: ECS workspace secrets only in warren's store, delivered through the workspace's EFS volume (no SSM) (#44) (71280c2)
- feat(server): route bedrock-mode workspaces through a configured Bedrock gateway (#41) (225434d)
- fix: control plane never reads SSM (outbox mirror), Encrypt-only KMS, session-manager-plugin in the server image (#39) (cf22f5f)
- refactor(sidecar): reduce warren-sidecar to the in-container agent-state recorder (#38) (ab4a740)
- fix(server): drop the unused stored sidecar token and delete existing ones (#34) (eef6926)
- fix(runtime): close workspace-to-host paths and migrate off the shared podman bridge (#35) (f68bb04)
- fix(server): isolate folder clones from the root mount, protect local git stores (#36) (5e7179c)
- fix: ECS state integrity (SSM/SQLite secret divergence, single SQLite writer, EFS encryption) (#33) (959503c)
- fix(server): pin host git's object store and bound pull runtime (#32) (27bf977)
- fix(sidecar): authenticate every route, provision a per-workspace token, no-follow file access (#30) (4cbf8c0)
- fix(runtime): isolate podman and docker workspaces from each other on the network (#29) (cdcd630)
- fix(server): atomic security limits; loopback-by-default listener (#28) (7efdf17)
- fix(local): workspace id/mount path safety and untrusted legacy state (#27) (f2e0234)
- deps: raise cryptography, fastapi, uvicorn, mcp caps and refresh flagged lock entries (#21) (c048493)
- build(deps): bump the python group with 3 updates (#20) (003fdc2)

## warren-docker-dev-base 1.0.1 (2026-10-30)

- build(deps): bump the docker group across 3 directories with 3 updates (#50) (f40ffb1)

## warren-ecs-base 1.4.0 (2026-10-30)

- feat(ecs): per-owner EBS bare-repo seed snapshots (WARREN_ECS_EBS_BARE_SEEDS) (#57) (b001625)
- feat: EBS workspace storage for ECS (WARREN_ECS_WORKSPACE_STORAGE / template ecs_storage) (#48) (293ba53)
- feat: ECS workspace secrets only in warren's store, delivered through the workspace's EFS volume (no SSM) (#44) (71280c2)

## warren-ecs-dev-base 1.2.0 (2026-10-30)

- build(deps): bump the docker group across 3 directories with 3 updates (#50) (f40ffb1)
- feat: EBS workspace storage for ECS (WARREN_ECS_WORKSPACE_STORAGE / template ecs_storage) (#48) (293ba53)
- build(deps): bump scottcowan/warren-ecs-base (#18) (f24a03a)

## warren-server 1.5.0 (2026-10-30)

- feat: EBS workspace storage for ECS (WARREN_ECS_WORKSPACE_STORAGE / template ecs_storage) (#48) (293ba53)
- fix: warn on zero-template projects at load, reject at write (#54) (a19781c)

## warren-ecs-base 1.3.0 (2026-10-30)

- feat: EBS workspace storage for ECS (WARREN_ECS_WORKSPACE_STORAGE / template ecs_storage) (#48) (293ba53)

## warren-ecs-dev-base 1.1.0 (2026-10-30)

- feat: EBS workspace storage for ECS (WARREN_ECS_WORKSPACE_STORAGE / template ecs_storage) (#48) (293ba53)

## warren-server 1.4.0 (2026-10-27)

- feat: per-user ECS storage and network isolation (WARREN_ECS_OWNER_STORAGE) (#46) (3cf23fa)

## warren-server 1.3.0 (2026-10-27)

- feat: ECS workspace secrets only in warren's store, delivered through the workspace's EFS volume (no SSM) (#44) (71280c2)

## warren-ecs-base 1.2.0 (2026-10-27)

- feat: ECS workspace secrets only in warren's store, delivered through the workspace's EFS volume (no SSM) (#44) (71280c2)

## warren-server 1.2.0 (2026-10-26)

- feat(server): route bedrock-mode workspaces through a configured Bedrock gateway (#41) (225434d)

## warren-server 1.1.3 (2026-10-23)

- fix: control plane never reads SSM (outbox mirror), Encrypt-only KMS, session-manager-plugin in the server image (#39) (cf22f5f)

## warren-server 1.1.2 (2026-10-23)

- refactor(sidecar): reduce warren-sidecar to the in-container agent-state recorder (#38) (ab4a740)
- fix(server): drop the unused stored sidecar token and delete existing ones (#34) (eef6926)
- fix(runtime): close workspace-to-host paths and migrate off the shared podman bridge (#35) (f68bb04)
- fix(server): isolate folder clones from the root mount, protect local git stores (#36) (5e7179c)
- fix: ECS state integrity (SSM/SQLite secret divergence, single SQLite writer, EFS encryption) (#33) (959503c)
- fix(server): pin host git's object store and bound pull runtime (#32) (27bf977)
- fix(sidecar): authenticate every route, provision a per-workspace token, no-follow file access (#30) (4cbf8c0)
- fix(runtime): isolate podman and docker workspaces from each other on the network (#29) (cdcd630)
- fix(server): atomic security limits; loopback-by-default listener (#28) (7efdf17)
- fix(local): workspace id/mount path safety and untrusted legacy state (#27) (f2e0234)

## warren-docker-base 1.0.2 (2026-10-23)

- refactor(sidecar): reduce warren-sidecar to the in-container agent-state recorder (#38) (ab4a740)
- fix(sidecar): authenticate every route, provision a per-workspace token, no-follow file access (#30) (4cbf8c0)

## warren-server 1.1.1 (2026-10-23)

- deps: raise cryptography, fastapi, uvicorn, mcp caps and refresh flagged lock entries (#21) (c048493)
- build(deps): bump the python group with 3 updates (#20) (003fdc2)

## warren-ecs-dev-base 1.0.1 (2026-10-23)

- build(deps): bump scottcowan/warren-ecs-base (#18) (f24a03a)

