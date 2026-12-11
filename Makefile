.PHONY: all build build-dev dist-check-cgo dist-deb dist-test-release antlr clean docker-images gazelle go.mod licenses mocks mocksdiff protobuf scion-topo test test-integration write_all_source_files git-version

build-dev:
	rm -f bin/*
	bazel build //:scion //:scion-ci //:scion-topo
	tar -kxf bazel-bin/scion.tar -C bin
	tar -kxf bazel-bin/scion-ci.tar -C bin
	tar -kxf bazel-bin/scion-topo.tar -C bin

build:
	rm -f bin/*
	bazel build //:scion
	tar -kxf bazel-bin/scion.tar -C bin

# BFLAGS is optional. It may contain additional command line flags for CI builds. Currently this is:
# "--file_name_version=$(tools/git-version)" to include the git version in the artifacts names.
dist-deb: dist-check-cgo
	bazel build //dist:deb_all $(BFLAGS)
	@ # These artefacts have unique names but varied locations. Link them somewhere convenient.
	@ mkdir -p installables
	@ cd installables ; ln -sfv ../bazel-out/*/bin/dist/*.deb .

# No dist-check-cgo here: cgo_test only covers the deb and rpm architectures.
# The openwrt platform has no cgo_off and its own musl C toolchain,
# see //dist/openwrt:openwrt_amd64 and //dist/openwrt:x86_64_openwrt_toolchain.
# These packages were always built with cgo.
dist-openwrt:
	bazel build //dist:openwrt_all $(BFLAGS)
	@ # These artefacts have unique names but varied locations. Link them somewhere convenient.
	@ mkdir -p installables
	@ cd installables ; ln -sfv ../bazel-out/*/bin/dist/*.ipk .

dist-openwrt-testing:
	bazel build //dist:openwrt_testing_all $(BFLAGS)
	@ # These artefacts have unique names but varied locations. Link them somewhere convenient.
	@ mkdir -p installables
	@ cd installables ; ln -sfv ../bazel-out/*/bin/dist/*.ipk .

dist-rpm: dist-check-cgo
	bazel build //dist:rpm_all $(BFLAGS)
	@ # These artefacts have unique names but varied locations. Link them somewhere convenient.
	@ mkdir -p installables
	@ cd installables ; ln -sfv ../bazel-out/*/bin/dist/*.rpm .

# Checks that the binaries we are about to package are built with cgo. Without cgo their
# sqlite driver is a stub that fails at runtime.
dist-check-cgo:
	bazel test //dist/test:cgo_test $(BFLAGS)

# Install every package and start the services from their units. Includes tests excluded
# from the per-PR runs, hence the explicit target list. Only covers architectures we can
# execute, see dist/test/README.md.
dist-test-release:
	bazel test $(BFLAGS) \
		//dist/test:cgo_test \
		//dist/test:deb_test \
		//dist/test:deb_test_i386 \
		//dist/test:rpm_test \
		//dist/test:openwrt_test

# all: performs the code-generation steps and then builds; the generated code
# is git controlled, and therefore this is only necessary when changing the
# sources for the code generation.
# Use NOTPARALLEL to force correct order.
# Note: From GNU make 4.4, this still allows building any other targets (e.g. lint) in parallel.
.NOTPARALLEL: all
all: protobuf mocks gazelle build-dev antlr write_all_source_files licenses

clean:
	bazel clean
	rm -f bin/*
	docker image ls --filter label=org.scion -q | xargs --no-run-if-empty docker image rm

scrub:
	bazel clean --expunge
	rm -f bin/*
	rm -f installables/*

test:
	bazel test --config=unit_all

test-integration:
	bazel test --config=integration_all

go.mod:
	bazel run --config=quiet @rules_go//go -- mod tidy

docker-images:
	@echo "Build images"
	bazel build //docker:prod //docker:test
	@echo "Load images"
	@bazel cquery '//docker:prod union //docker:test' --output=files 2>/dev/null | xargs -I{} docker load --input {}

protobuf:
	rm -rf bazel-bin/pkg/proto/*/go_default_library_/github.com/scionproto/scion/pkg/proto/*
	bazel build --output_groups=go_generated_srcs //pkg/proto/...
	rm -f pkg/proto/*/*.pb.go
	cp -r bazel-bin/pkg/proto/*/go_default_library_/github.com/scionproto/scion/pkg/proto/* pkg/proto
	cp -r bazel-bin/pkg/proto/*/*/go_default_library_/github.com/scionproto/scion/pkg/proto/* pkg/proto
	chmod 0644 pkg/proto/*/*.pb.go pkg/proto/*/*/*.pb.go

mocks:
	bazel run //tools:gomocks

mocksdiff:
	bazel run //tools:gomocks -- diff

gazelle: go.mod
	bazel run //:gazelle --verbose_failures --config=quiet
	./tools/buildrill/go_integration_test_sync

licenses:
	tools/licenses.sh

antlr:
	antlr/generate.sh fix
	bazel run @rules_go//go -- fmt antlr/sequence/*.go
	bazel run @rules_go//go -- fmt antlr/traffic_class/*.go

write_all_source_files:
	bazel run //:write_all_source_files

.PHONY: lint lint-bazel lint-bazel-buildifier lint-doc lint-doc-mdlint lint-doc-paths lint-doc-sphinx lint-go lint-go-bazel lint-go-gazelle lint-go-golangci lint-go-semgrep lint-monitoring lint-monitoring-promtool lint-openapi lint-openapi-spectral lint-protobuf lint-protobuf-buf

# Enable --keep-going if all goals specified on the command line match the pattern "lint%"
ifeq ($(filter-out lint%, $(MAKECMDGOALS)), )
MAKEFLAGS+=--keep-going
endif

lint: lint-go lint-bazel lint-protobuf lint-openapi lint-doc lint-monitoring

lint-go: lint-go-gazelle lint-go-bazel lint-go-golangci lint-go-semgrep

lint-go-gazelle:
	$(info ==> $@)
	bazel run //:gazelle_diff --verbose_failures --config=quiet

lint-go-bazel:
	$(info ==> $@)
	@tools/quiet bazel test --config lint //...

GO_BUILD_TAGS_ARG=$(shell bazel info --ui_event_filters=-stdout,-stderr --announce_rc --noshow_progress 2>&1 | grep "'build' options" | sed -n "s/^.*--define gotags=\(\S*\).*/--build-tags \1/p" )

lint-go-golangci:
	$(info ==> $@)
	@tools/quiet bazel run --config=quiet @rules_go//go -- run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run --config="${PWD}/.golangci.yml" $(GO_BUILD_TAGS_ARG),lint ./...

lint-go-semgrep:
	$(info ==> $@)
	@if [ -t 1 ]; then tty=true; else tty=false; fi; \
		tools/quiet docker run --tty=$$tty --rm -v "${PWD}:/src" returntocorp/semgrep@sha256:3bef9d533a44e6448c43ac38159d61fad89b4b57f63e565a8a55ca265273f5ba semgrep --config=/src/tools/lint/semgrep --error

lint-bazel: lint-bazel-buildifier lint-bazel-writeall

lint-bazel-buildifier:
	$(info ==> $@)
	@tools/quiet bazel run --config=quiet //:buildifier_check

lint-bazel-writeall:
	$(info ==> $@)
	@tools/quiet ./tools/lint/write_source_files_sync

lint-protobuf: lint-protobuf-buf

lint-protobuf-buf:
	$(info ==> $@)
	@tools/quiet bazel run --config=quiet @rules_go//go -- run github.com/bufbuild/buf/cmd/buf@v1.53.0 lint --disable-symlinks

lint-openapi: lint-openapi-spectral

lint-openapi-spectral:
	$(info ==> $@)
	@tools/quiet bazel run --config=quiet //:spectral -- lint --ruleset ${PWD}/spec/.spectral.yml ${PWD}/spec/*.gen.yml

lint-doc: lint-doc-mdlint lint-doc-paths lint-doc-sphinx

lint-doc-mdlint:
	$(info ==> $@)
	@if [ -t 1 ]; then tty=true; else tty=false; fi; \
		tools/quiet docker run --tty=$$tty --rm -v ${PWD}:/workdir davidanson/markdownlint-cli2:v0.12.1

lint-doc-paths:
	$(info ==> $@)
	@tools/quiet ./tools/lint/doc_paths

lint-doc-sphinx:
	$(info ==> $@)
	@tools/quiet bazel test --config=lint //doc:sphinx_lint_test

lint-monitoring: lint-monitoring-promtool

PROMTOOL=docker run --rm -i -v "${PWD}/dist/monitoring/prometheus:/rules:ro" -w /rules --entrypoint promtool prom/prometheus:v3.5.1

lint-monitoring-promtool:
	$(info ==> $@)
	@tools/quiet $(PROMTOOL) check rules scion-alerts.yml
	@tools/quiet $(PROMTOOL) test rules scion-alerts_test.yml
	@tools/quiet bazel build --config=quiet //dist/monitoring:dashboard_rules
	@tools/quiet sh -c '$(PROMTOOL) check rules --lint=none < bazel-bin/dist/monitoring/dashboard_rules.json'
