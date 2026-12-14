from pathlib import Path

from streamlit.testing.v1 import AppTest

UI = str(Path(__file__).resolve().parents[1] / "ui" / "streamlit_app.py")


def test_streamlit_app_renders_and_chats(db_path, monkeypatch):
    monkeypatch.setenv("RETAIL_DB_PATH", db_path)
    monkeypatch.setenv("HITL_DB_PATH", ":memory:")
    at = AppTest.from_file(UI, default_timeout=30).run()
    assert not at.exception
    at.sidebar.selectbox[0].select("U-101").run()
    at.chat_input[0].set_value("Where is ORD-1002?").run()
    assert not at.exception
    assert any("USB-C Cable" in m.markdown[0].value for m in at.chat_message if m.name == "assistant")
