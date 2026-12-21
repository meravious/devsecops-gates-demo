#!/bin/sh
# Prints base= and head= for this PR's or push's own commits. A manual run or a new branch uses the
# branch's commits since it left main. Never the whole history.
case "$GITHUB_EVENT_NAME" in
  pull_request) base=$(jq -r .pull_request.base.sha "$GITHUB_EVENT_PATH"); head=$(jq -r .pull_request.head.sha "$GITHUB_EVENT_PATH") ;;
  push) base=$(jq -r .before "$GITHUB_EVENT_PATH"); head=$(jq -r .after "$GITHUB_EVENT_PATH") ;;
  *) base=""; head=$(git rev-parse HEAD) ;;
esac
git cat-file -e "$base^{commit}" 2>/dev/null || base=$(git merge-base origin/main "$head")
echo "base=$base head=$head"
echo "Scan range: ${base%"${base#???????}"}..${head%"${head#???????}"} ($(git rev-list --count "$base..$head") commit(s))" >&2
