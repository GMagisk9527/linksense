include $(TOPDIR)/rules.mk

PKG_NAME:=linksense
PKG_VERSION?=0.2.0
PKG_RELEASE:=1

PKG_MAINTAINER:=GMagisk9527
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE

include $(INCLUDE_DIR)/package.mk

define Package/linksense
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Zero-config link-sensing AQM observer (shadow mode)
  URL:=https://github.com/GMagisk9527/linksense
  DEPENDS:=
endef

define Package/linksense/description
  Zero-dependency pure-Rust link-sensing observer and offload conflict checker
  for OpenWrt. V1 runs in strictly read-only shadow mode: it monitors WAN
  throughput, reads local qdisc stats via Netlink RTM_GETQDISC, checks
  SFO/HFO/bridger offloading compatibility, and runs multi-target ICMP
  Timestamp OWD probes without modifying tc or firewall settings.
endef

define Package/linksense/conffiles
/etc/config/linksense
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	if [ -z "$(LINKSENSE_BIN)" ] || [ ! -f "$(LINKSENSE_BIN)" ]; then \
		echo "ERROR: set LINKSENSE_BIN=/path/to/prebuilt/linksense (musl binary)" >&2; \
		exit 1; \
	fi
	$(CP) "$(LINKSENSE_BIN)" "$(PKG_BUILD_DIR)/linksense"
	if [ -f "$(CURDIR)/LICENSE" ]; then \
		$(CP) "$(CURDIR)/LICENSE" "$(PKG_BUILD_DIR)/LICENSE"; \
	elif [ -f "$(CURDIR)/../LICENSE" ]; then \
		$(CP) "$(CURDIR)/../LICENSE" "$(PKG_BUILD_DIR)/LICENSE"; \
	fi
endef

define Build/Compile
endef

define Package/linksense/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/linksense $(1)/usr/sbin/linksense
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/linksense.config $(1)/etc/config/linksense
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/linksense.init $(1)/etc/init.d/linksense
endef

$(eval $(call BuildPackage,linksense))
