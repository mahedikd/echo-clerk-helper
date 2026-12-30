.PHONY: check version

check:
	go test ./...
	go test -race ./...
	go vet ./...
	go mod verify

version: check
	@test -n "$(v)" && printf '%s\n' "$(v)" | grep -Eq '^2\.[0-9]+\.[0-9]+$$' || { echo "Usage: make version v=2.x.y"; exit 1; }
	@test "$$(git branch --show-current)" = main || { echo "Release from main"; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "Commit changes before release"; exit 1; }
	git tag -a "v$(v)" -m "Release v$(v)"
	git push --atomic origin main "refs/tags/v$(v)"
