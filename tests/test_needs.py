"""What the plugin needs of a machine (0.11.2: NEEDS, the needs plan's rows, liminal-libs 1.103.0): Windows, required;
a desktop for its changes (UAC), a part. The World tab's internet and Npcap left with the tab (0.11.0: it is
plugin-platform-worldwideweb's). Its base's NEEDS is read through getattr alone (by ast here: a plain Firewall.NEEDS
would fail to load, the library's Firewall declaring none), and its own not_for_here() says the same off Windows.
Judged against the library's recorded machines once it has them; nothing of this machine is read."""
from __future__ import annotations

import ast
import copy
import inspect

import pytest

import plugin_platform_firewall_windows as module
from liminal_libs.machines.windows import PowerShell
from plugin_platform_firewall_windows import WindowsFirewallPlugin
from test_plugin import FakeWindows


def test_the_bases_needs_are_read_through_getattr_alone():
    tree = ast.parse(inspect.getsource(module))
    assert [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == "NEEDS"] == []
    read = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "getattr"
            and len(n.args) == 3 and isinstance(n.args[1], ast.Constant) and n.args[1].value == "NEEDS"]
    assert len(read) == 1 and read[0].args[0].id == "Firewall"
    assert isinstance(read[0].args[2], ast.Tuple) and not read[0].args[2].elts
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.AnnAssign) and getattr(n.target, "id", "") == "NEEDS"]


def test_its_rows_windows_required_the_rest_parts():
    rows = WindowsFirewallPlugin.NEEDS
    assert [(r[0], r[1], r[2]) for r in rows] == [("kernel", "windows", "required"), ("desktop", "yes", "part")]
    assert all(len(r) == 4 and all(isinstance(x, str) and x for x in r) for r in rows)
    words = {r[0]: r[3] for r in rows}
    assert "UAC" in words["desktop"]
    assert not [r for r in rows if "World" in r[3] or r[1] == "npcap"]  # the World Wide Web tab's, since 0.11.0


def test_the_librarys_own_check_of_them():
    needs = pytest.importorskip("liminal_libs.needs", reason="the library has no needs module yet (1.103.0)")
    assert needs.says(WindowsFirewallPlugin) and needs.problems(WindowsFirewallPlugin) == []
    assert needs.problems(module.MACHINE) == []


def _judged(needs, raw, **over):
    from liminal_libs import facts

    raw = copy.deepcopy(raw)
    raw.update(over)
    a = needs.judge(needs.declared(WindowsFirewallPlugin), facts.parse_windows(raw))
    return a, {r["attribute"]: r["state"] for r in a["rows"]}


def test_judged_met_on_every_windows_and_not_for_any_linux():
    needs = pytest.importorskip("liminal_libs.needs", reason="the library has no needs module yet (1.103.0)")
    machines = pytest.importorskip("liminal_libs.needs_machines")
    rows = needs.declared(WindowsFirewallPlugin)
    for name in machines.WINDOWS:
        a = needs.judge(rows, machines.facts_of(name))
        assert a["met"] is True and a["sort"] == "", name
    own = WindowsFirewallPlugin(PowerShell(runner=FakeWindows(), env={}), system="linux").not_for_here()
    assert own == "Windows Defender Firewall is Windows' own, and this machine runs Linux"
    for name in machines.LINUX:
        a = needs.judge(rows, machines.facts_of(name), own=own)
        assert a["met"] is False and a["sort"] == "machine", name  # shaded: nothing can change it here
        assert {r["attribute"]: r["state"] for r in a["rows"]}["kernel"] == "unmet" and a["rows"][0]["said"] == own


def test_its_parts_each_said_alone_the_plugin_staying():
    needs = pytest.importorskip("liminal_libs.needs", reason="the library has no needs module yet (1.103.0)")
    machines = pytest.importorskip("liminal_libs.needs_machines")
    pc = machines.WINDOWS["this-pc"][1]
    a, states = _judged(needs, pc)
    assert a["met"] is True and states == {"kernel": "met", "desktop": "met"}
    a, states = _judged(needs, pc, desktop=False)
    assert a["met"] is True and a["sort"] == ""  # its part alone: the rules are read and changed as before
    assert states == {"kernel": "met", "desktop": "unmet"}
    how = {r["attribute"]: r["how"] for r in a["rows"]}
    assert how["desktop"] == "start it from a signed-in desktop"
