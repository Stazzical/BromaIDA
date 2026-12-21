from typing import Literal

from broma_ida.metadata import PLUGIN_NAME

try:
    from PySide6 import QtCore, QtWidgets
except ImportError:
    # older IDA versions use PyQt5 shims instead
    from PyQt5 import QtCore, QtWidgets

__all__ = ["BatchPopup"]


class BatchPopup(QtWidgets.QDialog):
    """
    Closing the window returns "cancel".
    """

    decision: Literal["first", "second", "individual", "cancel"] = "cancel"
    """The button pressed. "cancel" if the window was closed."""
    apply_to_rest: bool = False
    """Whether the decision was meant for every remaining item too."""

    def __init__(
        self,
        text: str,
        first: str,
        second: str,
        remaining: int = 0,
        noun: str = "item",
        title: str = PLUGIN_NAME,
        parent: QtWidgets.QWidget | None = None
    ):
        """
        Creates a batch popup.

        Args:
            text (str): The question.
            first (str): Caption of the first (safe) button.
            second (str): Caption of the second (default) button.
            remaining (int, optional): How many items are waiting after
                this one. The checkbox and the third button are hidden
                when `0`. Defaults to `0`.
            noun (str, optional): What the items are called in the checkbox.
                Defaults to `"item"`.
            title (str, optional): Title of the popup.
                Defaults to `broma_ida.metadata.PLUGIN_NAME`.
            parent (QWidget, optional): The parent window.
                Defaults to IDA's active window.
        """
        super().__init__(
            parent if parent is not None
            else QtWidgets.QApplication.activeWindow()
        )

        self.setWindowTitle(title)
        self.setWindowFlag(
            QtCore.Qt.WindowType.WindowContextHelpButtonHint, False
        )

        self._all: QtWidgets.QCheckBox | None = None

        first_button = QtWidgets.QPushButton(first)
        second_button = QtWidgets.QPushButton(second)
        second_button.setDefault(True)

        first_button.clicked.connect(lambda *_: self._finish("first"))
        second_button.clicked.connect(lambda *_: self._finish("second"))

        buttons = QtWidgets.QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(first_button)
        buttons.addWidget(second_button)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(QtWidgets.QLabel(text))

        if remaining > 0:
            self._all = QtWidgets.QCheckBox(
                f"Do this for the {remaining} remaining {noun}(s)"
            )
            layout.addWidget(self._all)

            individual = QtWidgets.QPushButton("Choose Individually...")
            individual.clicked.connect(lambda *_: self._finish("individual"))
            buttons.addWidget(individual)

        layout.addLayout(buttons)
        second_button.setFocus()

    def _finish(self, decision: Literal["first", "second", "individual"]) -> None:
        self.decision = decision
        self.apply_to_rest = (
            decision != "individual"
            and self._all is not None
            and self._all.isChecked()
        )
        self.accept()

    def ask(self) -> Literal["first", "second", "individual", "cancel"]:
        """
        Shows the popup.

        Returns:
            Literal["first", "second", "individual", "cancel"]:
                The button pressed, or `"cancel"` if the window was closed.
        """
        self.exec()
        return self.decision
