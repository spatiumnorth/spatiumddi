### Fixed

- The appliance image bake reads a Docker image's build time with its UTC
  offset. On a build host whose Docker reports local time, every image's age
  was wrong by that offset, so a fresh image could be refused as stale, or a
  stale one accepted (#5949).
