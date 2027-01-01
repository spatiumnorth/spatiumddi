### Fixed

- **Global search now finds a subnet-bound API token's own subnet when a superadmin owns the token.** A token bound to one subnet and minted by a superadmin who holds no role, such as the built-in `admin`, got an empty search and no `subnet` search type, although the subnet's own routes answered it. It now finds that subnet, and still no row outside its binding. The same applies to the Copilot's `global_search` tool. ([#6393](https://github.com/spatiumnorth/spatiumddi/issues/6393))
