ifeq ($(filter clean distclean,$(MAKECMDGOALS)),)
ifeq ($(wildcard config.mk),)
$(error run ./configure first)
endif
endif
-include config.mk

INSTALL = install
D = $(DESTDIR)

SUBST = sed -e 's|@sbindir@|$(sbindir)|g' -e 's|@libexecdir@|$(libexecdir)|g' \
	-e 's|@confdir@|$(confdir)|g'
# An existing configuration is never overwritten.
CONF = conf() { [ -e "$$2" ] || $(INSTALL) -m 600 "$$1" "$$2"; }; conf

sensor-systemd = systemd/hp-sensor.service systemd/hp-local-nets.service systemd/hp-local-nets
enforcer-systemd = systemd/hp-enforcer.service
band-systemd = systemd/hp-band.service

ifeq ($(SENSOR),yes)
BUILD += hp-sensor $(sensor-$(INIT))
TARGETS += install-sensor install-sensor-$(INIT)
endif
ifeq ($(ENFORCER),yes)
BUILD += hp-enforcer $(enforcer-$(INIT))
TARGETS += install-enforcer install-enforcer-$(INIT)
endif
ifeq ($(BAND),yes)
BUILD += $(band-$(INIT))
TARGETS += install-band install-band-$(INIT)
endif

ifeq ($(RSYSLOG),yes)
BUILD += rsyslog/hp-rsyslog.rsyslog
TARGETS += install-rsyslog
endif

all: $(BUILD)

hp-sensor: hp-sensor.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CURL_CFLAGS) -std=gnu11 -Wall -Wextra -o $@ $< $(LDFLAGS) $(CURL_LIBS)

%: %.in config.mk
	$(SUBST) $< >$@

install: all $(TARGETS)

install-sensor:
	$(INSTALL) -d $(D)$(sbindir)
	$(INSTALL) -m 755 hp-sensor $(D)$(sbindir)/hp-sensor

install-enforcer:
	$(INSTALL) -d $(D)$(sbindir)
	$(INSTALL) -m 755 hp-enforcer $(D)$(sbindir)/hp-enforcer

install-sensor-openwrt:
	$(INSTALL) -d $(D)$(sysconfdir)/config $(D)$(sysconfdir)/init.d \
		$(D)$(sysconfdir)/capabilities $(D)$(sysconfdir)/hotplug.d/iface
	$(CONF) openwrt/hp-sensor.config $(D)$(sysconfdir)/config/hp-sensor
	$(INSTALL) -m 755 openwrt/hp-sensor.init $(D)$(sysconfdir)/init.d/hp-sensor
	$(INSTALL) -m 755 openwrt/hp-sensor.hotplug $(D)$(sysconfdir)/hotplug.d/iface/90-hp-sensor
	$(INSTALL) -m 644 openwrt/hp-sensor.capabilities.json $(D)$(sysconfdir)/capabilities/hp-sensor.json

install-enforcer-openwrt:
	$(INSTALL) -d $(D)$(sysconfdir)/config $(D)$(sysconfdir)/init.d
	$(CONF) openwrt/hp-enforcer.config $(D)$(sysconfdir)/config/hp-enforcer
	$(INSTALL) -m 755 openwrt/hp-enforcer.init $(D)$(sysconfdir)/init.d/hp-enforcer

install-sensor-none:
	$(INSTALL) -d $(D)$(sysconfdir)
	$(CONF) hp-sensor.conf $(D)$(sysconfdir)/hp-sensor.conf

install-enforcer-none:
	$(INSTALL) -d $(D)$(sysconfdir)
	$(CONF) hp-enforcer.conf $(D)$(sysconfdir)/hp-enforcer.conf

install-sensor-systemd: install-sensor-none
	$(INSTALL) -d $(D)$(unitdir) $(D)$(libexecdir)
	$(INSTALL) -m 755 systemd/hp-local-nets $(D)$(libexecdir)/hp-local-nets
	$(INSTALL) -m 644 systemd/hp-sensor.service systemd/hp-local-nets.service \
		systemd/hp-local-nets.timer $(D)$(unitdir)/

install-enforcer-systemd: install-enforcer-none
	$(INSTALL) -d $(D)$(unitdir)
	$(INSTALL) -m 644 systemd/hp-enforcer.service $(D)$(unitdir)/

install-band:
	$(INSTALL) -d $(D)$(sbindir)
	$(INSTALL) -m 755 band/hp-band.py $(D)$(sbindir)/hp-band

install-band-none:
	$(INSTALL) -d $(D)$(sysconfdir)
	$(CONF) band/hp-band.conf $(D)$(sysconfdir)/hp-band.conf
	[ -e $(D)$(sysconfdir)/hp-band.allow ] || \
		$(INSTALL) -m 644 band/hp-band.allow $(D)$(sysconfdir)/hp-band.allow
	[ -e $(D)$(sysconfdir)/hp-band.rules ] || \
		$(INSTALL) -m 644 band/hp-band.rules $(D)$(sysconfdir)/hp-band.rules

install-band-systemd: install-band-none
	$(INSTALL) -d $(D)$(unitdir)
	$(INSTALL) -m 644 systemd/hp-band.service $(D)$(unitdir)/

# rsyslog itself is only told to use it by hand, see the snippet.
install-rsyslog:
	$(INSTALL) -d $(D)$(libexecdir) $(D)$(sysconfdir) $(D)$(docdir)/hp-rsyslog/examples
	$(INSTALL) -m 755 rsyslog/hp-rsyslog.py $(D)$(libexecdir)/hp-rsyslog
	$(CONF) rsyslog/hp-rsyslog.conf $(D)$(sysconfdir)/hp-rsyslog.conf
	$(INSTALL) -m 644 rsyslog/hp-rsyslog.rsyslog $(D)$(docdir)/hp-rsyslog/examples/10-hp-rsyslog.conf

check:
	python3 -I tests/test_band.py
	python3 -I tests/test_rules.py

clean:
	rm -f hp-sensor hp-enforcer $(sensor-systemd) $(enforcer-systemd) $(band-systemd) \
		rsyslog/hp-rsyslog.rsyslog

distclean: clean
	rm -f config.mk

.PHONY: all install check clean distclean install-sensor install-enforcer \
	install-sensor-openwrt install-enforcer-openwrt install-sensor-none \
	install-enforcer-none install-sensor-systemd install-enforcer-systemd \
	install-band install-band-none install-band-systemd install-rsyslog
