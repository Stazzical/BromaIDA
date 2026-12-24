import json
from typing import Any

from ida_netnode import netnode

from broma_ida.data import storage


FORMAT = 2


def _migrate_1(raw: dict[str, Any]) -> dict[str, Any]:
    """Format 1: flat keys with '__format__' sitting beside them."""
    state = storage.fresh(FORMAT)
    state["data"] = {k: v for k, v in raw.items() if k != "__format__"}

    # anything imported before v9 used the 2.208x headers
    if "types.digest" in state["data"]:
        state["data"].setdefault("import.mode", "gd-2.208x")

    return state


_MIGRATIONS = {1: _migrate_1}


def _warn(msg: str) -> None:
    print(f"[!] BromaIDA.IDBState: {msg}")


class IDBState:
    """State data tied to the IDB using a netnode."""

    _NODE_NAME = "$ BromaIDA.state"
    """Name to use for the netnode."""
    _BLOB_TAG = ord("J")
    """One-byte private label for the blob array on the netnode that holds the JSON data."""

    def _load(self) -> dict[str, Any]:
        """Safely load the netnode used to store state data on the IDB."""
        if not netnode.exist(self._NODE_NAME):
            return storage.fresh(FORMAT)
        blob = netnode(self._NODE_NAME).getblob(0, self._BLOB_TAG)
        if not blob:
            return storage.fresh(FORMAT)

        try:
            raw = json.loads(blob.decode("utf-8"))
            fmt = raw["__meta__"]["format"] if "__meta__" in raw else raw["__format__"]
            if not isinstance(fmt, int):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            _warn("data is unreadable; starting from empty state")
            return storage.fresh(FORMAT)

        if fmt < FORMAT:
            print("[!] BromaIDA.IDBState: Migrating 'IDB state' to new format version...")
        # will run any format upgrades if needed
        state = storage.check_format(raw, fmt, FORMAT, _MIGRATIONS, "IDB state")
        if not isinstance(state.get("data"), dict) or not isinstance(state.get("options"), dict):
            _warn("data has a bad layout; starting from empty state")
            return storage.fresh(FORMAT)

        return state

    def _write(self, state: dict[str, Any]) -> None:
        text = storage.dump(state)
        node = netnode(self._NODE_NAME, 0, True)
        node.setblob(text.encode("utf-8"), 0, self._BLOB_TAG)

    # ---- options ----
    # concept idea: ability to set per-IDB override settings

    # ---- data ----

    def has_data(self, key: str) -> bool:
        storage.check_key(key)
        return key in self._load()["data"]

    def get_data(self, key: str, default: Any = None) -> Any:
        storage.check_key(key)
        return self._load()["data"].get(key, default)

    def set_data(self, key: str, value: Any) -> None:
        storage.check_key(key)
        value = storage.encode(value, storage.MAX_DATA_VALUE_BYTES, f"state '{key}'")
        state = self._load()
        state["data"][key] = value
        self._write(state)

    def delete_data(self, key: str) -> None:
        storage.check_key(key)
        state = self._load()
        if key in state["data"]:
            del state["data"][key]
            self._write(state)

    def clear(self) -> None:
        if netnode.exist(self._NODE_NAME):
            netnode(self._NODE_NAME).kill()
