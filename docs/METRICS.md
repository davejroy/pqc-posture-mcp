# Which install method do people use?

No telemetry is built into the tools. The numbers come from public counters.

| Method | Where the count comes from | Caveats |
|---|---|---|
| Desktop bundles | GitHub release asset `download_count`, one asset per version | Counts downloads, not installs |
| One-line installers | Release asset `download_count`, one file per version and platform | Counts only if people use the release URL; a copy elsewhere is not counted |
| Wheel | Release asset count | Every installer downloads it too, so it measures all installer runs plus manual downloads |
| PyPI | pypistats.org | Includes mirrors and bots |
| Docker | GHCR package page | Includes CI pulls |
| Plugin and MCP Registry | Not counted | Watch repo traffic (Insights, Traffic) |

Run `python3 scripts/download_stats.py` (needs `gh`) for a table. Compare methods with each other, not as headcount. Review after 60 to 90 days and drop the lowest.
