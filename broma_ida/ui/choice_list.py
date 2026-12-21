from dataclasses import dataclass
from typing import Generic, Hashable, Sequence, TypeVar

try:
    from PySide6 import QtCore, QtWidgets
except ImportError:
    # older IDA versions use PyQt5 shims instead
    from PyQt5 import QtCore, QtWidgets

from broma_ida.metadata import PLUGIN_NAME

__all__ = ["ChoiceRow", "ChoiceList"]

T = TypeVar("T", bound=Hashable)


@dataclass(frozen=True)
class ChoiceRow(Generic[T]):
    key: T
    """Returned by `ChoiceList.ask()` when the row picks the second option."""
    cells: Sequence[str]
    """One text per column given to the list."""


class ChoiceList(QtWidgets.QDialog, Generic[T]):
    """
    Lists items with a pair of radio buttons per row.

    The first option is the safe default and what closing
    the window means, while the second is the action.
    """

    def __init__(
        self,
        rows: Sequence[ChoiceRow[T]],
        columns: Sequence[str],
        intro: str,
        first: str = "Keep",
        second: str = "Overwrite",
        title: str = PLUGIN_NAME,
        parent: QtWidgets.QWidget | None = None
    ):
        super().__init__(
            parent if parent is not None
            else QtWidgets.QApplication.activeWindow()
        )

        self._rows = list(rows)
        self._first: list[QtWidgets.QRadioButton] = []
        self._second: list[QtWidgets.QRadioButton] = []

        self.setWindowTitle(title)
        self.resize(720, 420)

        self._table = QtWidgets.QTableWidget(
            len(self._rows), 2 + len(columns), self
        )
        self._table.setHorizontalHeaderLabels([first, second, *columns])
        self._table.verticalHeader().setVisible(False)
        self._table.setEditTriggers(
            QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self._table.setSelectionMode(
            QtWidgets.QAbstractItemView.SelectionMode.NoSelection
        )

        header = self._table.horizontalHeader()
        header.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.Interactive)
        header.setMinimumSectionSize(40)
        header.setStretchLastSection(True)

        for index, row in enumerate(self._rows):
            self._add_row(index, row)

        self._table.resizeColumnsToContents()
        for col in range(self._table.columnCount()):
            if self._table.columnWidth(col) > 360:
                self._table.setColumnWidth(col, 360)

        first_all = QtWidgets.QPushButton(f"{first} all")
        second_all = QtWidgets.QPushButton(f"{second} all")
        cancel = QtWidgets.QPushButton("Cancel")
        ok = QtWidgets.QPushButton("OK")
        ok.setDefault(True)

        first_all.clicked.connect(lambda *_: self._finish(False))
        second_all.clicked.connect(lambda *_: self._finish(True))
        cancel.clicked.connect(self.reject)
        ok.clicked.connect(self.accept)

        buttons = QtWidgets.QHBoxLayout()
        buttons.addWidget(first_all)
        buttons.addWidget(second_all)
        buttons.addStretch(1)
        buttons.addWidget(cancel)
        buttons.addWidget(ok)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(QtWidgets.QLabel(intro))
        layout.addWidget(self._table, 1)
        layout.addLayout(buttons)

    def _add_row(self, index: int, row: ChoiceRow[T]) -> None:
        first = QtWidgets.QRadioButton()
        second = QtWidgets.QRadioButton()
        first.setChecked(True)

        # one group per row, parented to the dialog so it stays alive
        group = QtWidgets.QButtonGroup(self)
        group.addButton(first)
        group.addButton(second)

        self._first.append(first)
        self._second.append(second)

        self._table.setCellWidget(index, 0, self._centered(first))
        self._table.setCellWidget(index, 1, self._centered(second))

        for col, text in enumerate(row.cells, 2):
            self._table.setItem(index, col, QtWidgets.QTableWidgetItem(text))

    @staticmethod
    def _centered(widget: QtWidgets.QWidget) -> QtWidgets.QWidget:
        holder = QtWidgets.QWidget()
        layout = QtWidgets.QHBoxLayout(holder)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(widget)
        return holder

    def _set_all(self, second: bool) -> None:
        for first_radio, second_radio in zip(self._first, self._second):
            (second_radio if second else first_radio).setChecked(True)

    def _finish(self, second: bool) -> None:
        self._set_all(second)
        self.accept()

    def ask(self) -> set[T] | None:
        """
        Shows the dialog.

        Returns:
            set[T] | None: The keys of the rows set to the second option,
                or `None` if the dialog was cancelled or closed.
        """
        if not self.exec():
            return None

        return {
            row.key
            for row, radio in zip(self._rows, self._second)
            if radio.isChecked()
        }
