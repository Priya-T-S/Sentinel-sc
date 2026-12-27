# TODO

- [ ] Add a repository activity API that accepts a public GitHub repository and returns bounded recent commit history, contributor details, pull-request totals, and merge metadata.
  - The feature must show commit history and contributors.
  - Commit details must include the time of push/commit, what was added, and change counts where GitHub provides them.
  - Pull-request details must include who opened it, who merged it, merge time, and how many pull requests are represented.
  - Invalid, private, offline, rate-limited, and unavailable GitHub repositories must return a safe, readable error without breaking scan history.
- [ ] Add the repository activity experience to History without removing scan history and risk regression comparison.
  - Include repository selection, repository summary, contributor list, commit timeline, and pull-request/merge table.
  - Preserve existing scan selection, compare, delete, and PR-style review behavior.
- [ ] Validate the frontend typecheck/build and backend tests covering the new endpoint and existing GitHub behavior.
