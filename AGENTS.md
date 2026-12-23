# Agents

- Be concise.
- Write one sentence per line in prose (Markdown, comments), so that an edit doesn't reflow a paragraph.
- Prefer amending a commit that isn't pushed yet when the new work is related to it.
- Write commit messages as [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): a subject of 72 characters at most, and a short body if the subject isn't enough.
- A commit message only summarizes its diff, with no attribution suffix such as Co-Authored-By.
- Each commit has its tests and docs, and passes `make lint`, `make test`, `make e2e` and `make cover`.
