# Changelog

## [0.9.0] - 2026-12-15

### Added
- `--exclude-relations` for `paths`: ignore the given relation types (comma
  separated, case-insensitive) in paths, `reachable`, `distances`,
  `entry_points` and `entry_distances`. The result also lists
  `excluded_relations`.

## [0.8.0] - 2026-12-15

### Added
- `entry_points` and `entry_distances` in the path search result: every object
  that can reach a target within `--max-depth` and its hop count to the target.

## [0.7.0] - 2026-12-14

### Added
- `reachable` and `distances` in the path search result: every object reached
  within `--max-depth` and its hop count from the source.

## [0.6.0] - 2026-12-14

### Added
- `--all-paths` for `paths`: enumerate every simple path up to `--max-depth`,
  not only the shortest ones. Cycles are not followed twice.


## [0.5.0] - 2026-12-14

### Added
- `--through` filter for `paths`: keep only paths that pass through a given object.

## [0.4.0] - 2026-12-13

### Added

- `circular_groups` finding for groups that reach themselves through a `MemberOf` cycle.

## [0.3.0] - 2026-12-13

### Added

- `rbcd` finding for `AllowedToAct` (resource-based constrained delegation) edges.

## [0.2.0] - 2026-12-13

### Added

- Release workflow with tag check, build and GitHub release.
- README example test and examples directory.
- Clear errors for missing, invalid and empty dumps.

## [0.1.0] - 2026-12-13

- Initial release.
