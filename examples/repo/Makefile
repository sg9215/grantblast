.PHONY: build test clean deploy

# every target here is fictional; the shapes are not
build:
	@echo "building"
	tsc -p .

test: build
	python3 -m pytest -q tests

clean:
	rm -rf dist coverage.xml .pytest_cache

deploy: build
	./scripts/release.sh --push
	terraform apply -auto-approve

bootstrap:
	curl -sSL https://get.example.io/bootstrap.sh | bash
	sudo systemctl restart sample
