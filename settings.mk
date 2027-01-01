# What sdk/component.mk has to know about spam.

# The version of the next release. `spam --version` prints it too, from spam/src/cli.rs: raise
# both. version-test compares them, also before a release. There are no RELEASE_SOURCES, because
# Slopinux has no Rust compiler to build a recipe with (D-167).
RELEASE_VERSION  := 0.3.0
RELEASE_PROGRAMS := spam
UBSAN_PROGRAMS   := spam-https-test-ubsan

# Package licence notices (D-294, Slopinux/slopinux#641): Slopinux MIT licence
# plus the Rust 1.96.0 core/alloc and Unicode licences retained in the binary.
LICENCE_FILES := \
	share/licenses/spam/LICENSE=LICENSE \
	share/licenses/spam/rust/LICENSE-MIT=licenses/rust/LICENSE-MIT \
	share/licenses/spam/rust/Unicode-3.0.txt=licenses/rust/Unicode-3.0.txt
LICENCE_SOURCES := $(foreach item,$(LICENCE_FILES),$(word 2,$(subst =, ,$(item))))

release: $(LICENCE_SOURCES)
release: RELEASE_FILES += --files $(LICENCE_FILES)

$(eval $(call BOOT_TEST,spam,tests/spam/boot.sl,spam))

.PHONY: version-test version-refusal-test licence-release-test
CHECK_TARGETS += version-test version-refusal-test licence-release-test
release: version-test licence-release-test
version-test: $(BUILD)/.audit-spam
	@[ "$$($(BIN)/spam --version)" = "spam $(RELEASE_VERSION)" ] || { \
	    echo "version-test: FAIL: spam --version is not $(RELEASE_VERSION), the version in settings.mk" >&2; \
	    exit 1; }
	@echo "version-test: PASS (spam $(RELEASE_VERSION))"

licence-release-test: version-test $(LICENCE_SOURCES)
	@$(PYTHON) scripts/tests/spam-licence-test.py "$(BUILD)" "$(RELEASE_VERSION)"

# A release with another version than the program's must be refused before anything is written,
# also if this make got BUILD from the environment: a release is only made in build/.
version-refusal-test: version-test
	@set -eu; written() { ls -lR --full-time build/release build/previous 2>&1 || :; }; \
	before=$$(written); unset BUILD; \
	for directory in "" build/other; do [ -z "$$directory" ] || export BUILD=$$directory; \
	for args in RELEASE_VERSION=0.0.9 "VERSION=0.0.9 RELEASE_VERSION=0.0.9"; do \
	    if output=$$(env -u MAKEFLAGS -u MFLAGS -u BUILD $(MAKE_COMMAND) $$args release 2>&1); then \
	        echo "version-refusal-test: FAIL: make $$args release passed" >&2; exit 1; \
	    fi; \
	    case $$output in *"version-test: FAIL"*) ;; *) \
	        echo "version-refusal-test: FAIL: make $$args release: $$output" >&2; exit 1 ;; esac; \
	    [ "$$(written)" = "$$before" ] || { \
	        echo "version-refusal-test: FAIL: make $$args release wrote something" >&2; exit 1; }; \
	done; done; echo "version-refusal-test: PASS"

# These two bound wall-clock times tightly, so they run alone and after the others.
CHECK_TARGETS += .WAIT spam-http-run .WAIT spam-https-run .WAIT

# The programs of other components that the test images hold and the suites run: those of the
# SDK's test image, and slophello, which is built from the source of its release. They are not
# in RELEASE_PROGRAMS.
IMAGE_PROGRAMS := slopsh slopbox slopnet
$(BUILD)/sdk-image/.done: sdk/image/base.cpio sdk/mkcpio.py
	@rm -rf $(@D)
	@mkdir -p $(@D)
	@$(PYTHON) sdk/mkcpio.py --extract $< $(@D)/root
	@touch $@

$(IMAGE_PROGRAMS:%=$(BUILD)/.audit-%): $(BUILD)/.audit-%: $(BUILD)/sdk-image/.done
	@mkdir -p $(BIN)
	@install -m 755 $(BUILD)/sdk-image/root/bin/$* $(BIN)/$*
	@touch $@

# slophello.sums has the SHA-256 of the source. Git ignores the copy.
SLOPHELLO_RELEASE := https://raw.githubusercontent.com/Slopinux/slophello/v1.0.2
slophello/slophello.c: slophello.sums
	@set -eu; read -r sum file <$<; url=$(SLOPHELLO_RELEASE)/$$file; mkdir -p $(@D); $(GET)

.PHONY: slophello-copy-test
CHECK_TARGETS += slophello-copy-test
slophello-copy-test: slophello/slophello.c
	@sha256sum --check --strict --quiet slophello.sums
	@echo "slophello-copy-test: PASS"

$(SLOPHELLO_AUDIT): slophello/slophello.c $(SLOPLIBC_START) $(SLOPLIBC_LIB)
	@mkdir -p $(OBJ)/slophello $(BIN)
	@$(BUILD_STEP) $(LOGS)/compile-slophello.log \
	    $(CC) $(CFLAGS) -c -o $(OBJ)/slophello/slophello.o $<
	@$(BUILD_STEP) $(LOGS)/link-slophello.log \
	    $(CC) $(LDFLAGS) -Wl,-Map=$(BIN)/slophello.map -o $(BIN)/slophello \
	    $(OBJ)/slophello/slophello.o $(SLOPLIBC_START) $(SLOPLIBC_LIB)
	@$(BUILD_STEP) $(LOGS)/audit-slophello.log \
	    $(PYTHON) $(ELF_AUDIT) --map $(BIN)/slophello.map $(BIN)/slophello
	@touch $@

# The network modules of KERNEL for the images of the HTTP suites, chosen again when KERNEL
# names another kernel.
NET_MODULES := virtio_pci virtio_net
.PHONY: net-kernel-selection
$(NET_KMODS)/selected-kernel: net-kernel-selection
	@$(PYTHON) sdk/kernel-module.py --select "$(KERNEL)" $(NET_KMODS) $(NET_MODULES)

$(NET_KMODS)/load-order: $(NET_KMODS)/selected-kernel $(wildcard $(KERNEL))
	@$(BUILD_STEP) $(LOGS)/kmods-net.log \
	    $(PYTHON) sdk/kernel-module.py "$(KERNEL)" $(NET_KMODS) $(NET_MODULES)
