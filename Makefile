JAVA_HOME ?= $(HOME)/opt/jdk21
ANDROID_HOME ?= $(HOME)/Android/Sdk
ANDROID_NDK_HOME ?= $(ANDROID_HOME)/ndk/28.2.13676358
GOMOBILE ?= $(HOME)/go/bin/gomobile
FLUTTER ?= $(shell command -v flutter 2>/dev/null || echo $(HOME)/opt/flutter/bin/flutter)
AAR := clients/mobile/android/app/libs/opensase-core.aar

ISOLATION_IMAGE ?= opensase/isolation-session:dev
CONVERTER_IMAGE ?= opensase/isolation-converter:dev

.PHONY: isolation-image isolation-converter-image isolation-converter-smoke isolation-smoke apk-release test vet lint aar apk app-test portal portal-test bins dev-up dev-down e2e fmt sectest sectest-unit docs docs-serve

test:
	go test -race ./...

vet:
	go vet ./...

lint:
	golangci-lint run

# APK_VERSION also stamps the Go core: without it the app counts as a development build and
# refuses to update itself (ADR-0065).
aar:
	mkdir -p $(dir $(AAR))
	env JAVA_HOME=$(JAVA_HOME) ANDROID_HOME=$(ANDROID_HOME) ANDROID_NDK_HOME=$(ANDROID_NDK_HOME) \
		$(GOMOBILE) bind -target=android/arm64,android/amd64 -androidapi 29 -javapkg eu.opensase.core \
		$(if $(APK_VERSION),-ldflags "-X github.com/yuky2020/opensase/pkg/version.Version=$(APK_VERSION)") -o $(AAR) ./mobile

apk: aar
	cd clients/mobile && env JAVA_HOME=$(JAVA_HOME) ANDROID_HOME=$(ANDROID_HOME) $(FLUTTER) build apk --debug

# Release APK, signed with the keystore in ANDROID_KEYSTORE_FILE (and ANDROID_KEYSTORE_PASSWORD,
# ANDROID_KEY_ALIAS, ANDROID_KEY_PASSWORD) when set, otherwise with the debug keys (issue #82).
# APK_VERSION and APK_BUILD set versionName and versionCode (the release workflow passes the
# tag version and its run number, so every release can update the previous one).
apk-release: aar
	cd clients/mobile && env JAVA_HOME=$(JAVA_HOME) ANDROID_HOME=$(ANDROID_HOME) $(FLUTTER) build apk --release $(if $(APK_VERSION),--build-name=$(APK_VERSION) --dart-define=OPENSASE_VERSION=$(APK_VERSION)) $(if $(APK_BUILD),--build-number=$(APK_BUILD))

app-test:
	cd clients/mobile && $(FLUTTER) analyze && $(FLUTTER) test

# Admin portal (Flutter web), served by the Control Plane at /admin/ (-portal-dir clients/admin/build/web).
# --no-web-resources-cdn bundles CanvasKit so the portal does not load code from a CDN.
portal:
	cd clients/admin && $(FLUTTER) pub get && $(FLUTTER) build web --release --base-href /admin/ --no-web-resources-cdn

portal-test:
	cd clients/admin && $(FLUTTER) analyze && $(FLUTTER) test

bins:
	go build -o bin/ ./cmd/...

dev-up:
	cd deploy/dev && docker compose up -d --build

dev-down:
	cd deploy/dev && docker compose down

e2e:
	deploy/dev/e2e.sh

# Security suite (test/security/README.md). sectest: black box + Go checks against the
# running dev stack (deploy/dev/bootstrap.sh); SECTEST_DESTRUCTIVE=1 adds floods.
# sectest-unit: the Go checks that need no stack.
sectest:
	test/security/run.sh

sectest-unit:
	go test -count=1 -race -v -run '^TestUnit' ./test/security/go/

# Documentation site (GitHub Pages, mkdocs.yml). Needs: pip install -r docs/requirements.txt
docs:
	scripts/docs-prepare.sh
	NO_MKDOCS_2_WARNING=1 mkdocs build --strict

docs-serve:
	scripts/docs-prepare.sh
	NO_MKDOCS_2_WARNING=1 mkdocs serve

fmt:
	gofmt -w pkg cmd internal mobile

# Browser isolation session image (ADR-0059), rebuilt without cache so Chromium is current.
isolation-image:
	deploy/isolation/build.sh -refresh $(ISOLATION_IMAGE)

isolation-smoke:
	OPENSASE_SESSION_IMAGE=$(ISOLATION_IMAGE) deploy/isolation/smoke.sh

# Converter image for safe copies of downloads (ADR-0073), rebuilt without cache like the above.
isolation-converter-image:
	docker build --pull --no-cache -t $(CONVERTER_IMAGE) -f deploy/isolation/Dockerfile.converter .

isolation-converter-smoke:
	OPENSASE_CONVERTER_IMAGE=$(CONVERTER_IMAGE) go test -count=1 -tags isolationsmoke -run TestConverter -v ./internal/isolation
