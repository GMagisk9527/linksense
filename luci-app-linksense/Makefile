include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-linksense
PKG_VERSION?=0.1.2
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
  Displays live link telemetry, offload compatibility alerts, and basic UCI settings.
endef

define Package/luci-app-linksense/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-modulecache/*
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
endef

define Package/luci-app-linksense/install
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-linksense.json $(1)/usr/share/luci/menu.d/
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-linksense.json $(1)/usr/share/rpcd/acl.d/
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/linksense
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/linksense/overview.js $(1)/www/luci-static/resources/view/linksense/
endef

$(eval $(call BuildPackage,luci-app-linksense))
