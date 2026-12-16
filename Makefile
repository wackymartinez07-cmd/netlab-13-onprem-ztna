SHELL := /bin/bash
export GOTOOLCHAIN := local
export CHECKPOINT_DISABLE := 1
ANSIBLE := uvx --python 3.13 --from ansible-core==2.19.5 ansible-playbook

.PHONY: verify network access package layers soc
verify: layers package

layers: soc access
	python3 verify_layers.py

soc: network
	python3 -m unittest -q test_soc test_monitor
	python3 monitor.py replay

network:
	terraform -chdir=ipam fmt -check
	python3 lab.py build
	@set -eu; files=(build/{plan,provisioning,edge-a,edge-b,portal,origin-*}.json); sha256sum "$${files[@]}" > build/expected.sha256; \
	python3 lab.py build > build/second-render.log; \
	grep -E 'changed=0 .*failed=0' build/second-render.log; sha256sum -c build/expected.sha256
	python3 lab.py check build/plan.json
	python3 -m unittest -q test_lab test_ops
	$(ANSIBLE) -i ops/inventory.example.yml --syntax-check ops/install.yml

access:
	mkdir -p build
	cd gateway && go mod verify && go vet ./...
	cd gateway && go test -race -json -count=1 ./... > ../build/gateway-tests.jsonl || { tail -20 ../build/gateway-tests.jsonl; exit 1; }
	python3 verify_access.py

package:
	mkdir -p build
	cd gateway && CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o ../build/northstar .
	sha256sum build/northstar
