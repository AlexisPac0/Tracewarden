# The package of Fedora. Built by build.sh from programs that are already compiled: see docs/INSTALL.md.
#
# `source_dir` is the repository, `version_` and `release_` are given by build.sh. With `with_app`, also the desktop application.
%global debug_package %{nil}
%{!?release_:%global release_ 1}

Name:           tracewarden
Version:        %{version_}
Release:        %{release_}%{?dist}
Summary:        Watches a PC, and explains each attack that it sees
License:        (Apache-2.0 OR MIT) AND (GPL-2.0-only OR MIT)
URL:            https://github.com/AlexisPac0/Tracewarden
ExclusiveArch:  x86_64
BuildRequires:  systemd-rpm-macros
%{?systemd_requires}
%{?sysusers_requires_compat}
# Shows the alerts on the desktop, and who uses the webcam through PipeWire.
Recommends:     libnotify
Recommends:     pipewire-utils
# Cuts the network when asked to. Fedora has it, for its firewall.
Recommends:     nftables

%description
Tracewarden watches a machine and says when something looks like an attack: passwords
that are read, files that are encrypted, a program that lets others in, a USB stick that
types. Each alert comes with a sheet that explains it. Everything stays on the machine.

%if 0%{?with_app}
%package app
Summary:        The desktop application of Tracewarden
Requires:       %{name}%{?_isa} = %{version}-%{release}
# Asks for the password of an administrator, to say that something is normal.
Requires:       polkit

%description app
A window that shows what Tracewarden saw, what it means and what to do.
%endif

%install
cd %{source_dir}
DESTDIR=%{buildroot} packaging/install.sh
%if ! 0%{?with_app}
rm -rf %{buildroot}%{_bindir}/tracewarden-app %{buildroot}%{_datadir}
%endif
install -d -m 755 %{buildroot}%{_licensedir}/%{name}
install -m 644 LICENSE-* target/third-party/THIRD-PARTY-LICENSES.txt %{buildroot}%{_licensedir}/%{name}/

%if %{defined sysusers_create_compat}
# Since Fedora 42, rpm makes the user by itself.
%pre
%sysusers_create_compat %{source_dir}/packaging/systemd/tracewarden.sysusers
%endif

%post
%systemd_post tw-core.service tw-sensor.service tw-act.service
# A package usually waits to be turned on. Whoever installs this one wants to be watched, and would not know that it does nothing.
if [ $1 -eq 1 ] && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
    systemctl enable tw-core.service tw-sensor.service tw-act.service || :
    # Those of install.sh may be running.
    systemctl restart tw-core.service tw-sensor.service tw-act.service || :
fi

%preun
%systemd_preun tw-act.service tw-sensor.service tw-core.service
# Nobody is left offline by a program that is gone.
if [ $1 -eq 0 ]; then
    nft delete table inet tracewarden_cut 2>/dev/null || :
fi

%postun
%systemd_postun_with_restart tw-core.service tw-sensor.service tw-act.service

%posttrans
# A rule that was changed by hand is kept beside, as install.sh does: tw-core takes nothing else than rules in their folder.
find %{_sysconfdir}/tracewarden/rules -type f \( -name '*.rpmsave' -o -name '*.rpmorig' \) 2>/dev/null | while read -r old; do
    install -d -m 755 %{_sysconfdir}/tracewarden/rules.old
    name=${old##*/}
    mv -f "$old" "%{_sysconfdir}/tracewarden/rules.old/${name%.*}"
done

%files
%license %{_licensedir}/%{name}
%{_bindir}/tracewarden
%dir %{_libexecdir}/tracewarden
%{_libexecdir}/tracewarden/tw-core
%{_libexecdir}/tracewarden/tw-sensor
%{_libexecdir}/tracewarden/tw-act
%{_unitdir}/tw-core.service
%{_unitdir}/tw-sensor.service
%{_unitdir}/tw-act.service
%{_userunitdir}/tracewarden-notify.service
%{_sysusersdir}/tracewarden.conf
%dir %{_sysconfdir}/tracewarden
%dir %{_sysconfdir}/tracewarden/rules
%dir %{_sysconfdir}/tracewarden/rules/*
# When a new version has another one, the one that was changed by hand goes to rules.old.
%config %{_sysconfdir}/tracewarden/rules/*/*.toml

%if 0%{?with_app}
%files app
%{_bindir}/tracewarden-app
%{_datadir}/applications/tracewarden-app.desktop
%{_datadir}/icons/hicolor/scalable/apps/tracewarden.svg
%{_datadir}/polkit-1/actions/io.github.alexispac0.tracewarden.policy
%endif
