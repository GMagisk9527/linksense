include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-linksense
PKG_VERSION?=0.2.0
PKG_RELEASE:=1

PKG_MAINTAINER:=GMagisk9527
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-linksense
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Minimal LuCI status and config UI for LinkSense
  URL:=https://github.com/GMagisk9527/linksense
  PKGARCH:=all
  DEPENDS:=+linksense
endef

define Package/luci-app-linksense/description
  Lightweight pure-JS LuCI view for LinkSense (Services -> LinkSense).
  Displays live link telemetry, offload compatibility alerts, recent logs,
  and basic UCI settings, including Simplified Chinese (zh_Hans) translation.
endef

define Package/luci-app-linksense/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
rm -f /tmp/luci-indexcache* /tmp/luci-modulecache/*
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload >/dev/null 2>&1 || true
exit 0
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	if [ -f "$(CURDIR)/LICENSE" ]; then \
		$(CP) "$(CURDIR)/LICENSE" "$(PKG_BUILD_DIR)/LICENSE"; \
	elif [ -f "$(CURDIR)/../LICENSE" ]; then \
		$(CP) "$(CURDIR)/../LICENSE" "$(PKG_BUILD_DIR)/LICENSE"; \
	fi
endef

define Build/Compile
	if [ -n "$(PO2LMO)" ] && [ -x "$(PO2LMO)" ] && [ -f "$(CURDIR)/po/zh_Hans/linksense.po" ]; then \
		"$(PO2LMO)" "$(CURDIR)/po/zh_Hans/linksense.po" "$(PKG_BUILD_DIR)/linksense.zh-cn.lmo"; \
	elif [ -f "$(CURDIR)/linksense.zh-cn.lmo" ]; then \
		$(CP) "$(CURDIR)/linksense.zh-cn.lmo" "$(PKG_BUILD_DIR)/linksense.zh-cn.lmo"; \
	else \
		echo "WARN: PO2LMO not set; building without linksense.zh-cn.lmo" >&2; \
	fi
endef

define Package/luci-app-linksense/install
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-linksense.json $(1)/usr/share/luci/menu.d/
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-linksense.json $(1)/usr/share/rpcd/acl.d/
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/linksense
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/linksense/overview.js $(1)/www/luci-static/resources/view/linksense/
	if [ -f "$(PKG_BUILD_DIR)/linksense.zh-cn.lmo" ]; then \
		$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n; \
		$(INSTALL_DATA) "$(PKG_BUILD_DIR)/linksense.zh-cn.lmo" $(1)/usr/lib/lua/luci/i18n/linksense.zh-cn.lmo; \
	fi
endef

$(eval $(call BuildPackage,luci-app-linksense))
