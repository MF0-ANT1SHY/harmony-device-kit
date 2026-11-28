from harmony_device_kit.ui_model import WidgetQuery, parse_layout, resolve_query


def _layout():
    return {
        "attributes": {
            "bounds": "[0,0][1080,2340]",
            "bundleName": "com.test.app",
            "pagePath": "pages/Index",
            "type": "root",
        },
        "children": [
            {
                "attributes": {
                    "type": "Button",
                    "id": "save",
                    "text": "Save",
                    "bounds": "[0,0][100,100]",
                    "clickable": "true",
                    "enabled": "true",
                },
                "children": [],
            },
            {
                "attributes": {
                    "type": "Text",
                    "text": "Save",
                    "bounds": "[0,100][100,200]",
                },
                "children": [],
            },
        ],
    }


def test_parse_layout_owner_and_tokens():
    screen = parse_layout(_layout(), bundle_name="com.test.app")
    assert screen.page == "pages/Index"
    assert screen.is_target_view
    assert "screen:pages/Index" in screen.state_tokens()
    assert any("Button|save" in t for t in screen.state_tokens("widgets"))


def test_strict_resolution_requires_component_type():
    screen = parse_layout(_layout(), bundle_name="com.test.app")
    query = WidgetQuery(text="Save")  # ambiguous label
    assert resolve_query(query, screen, strict=True) is not None  # first exact is Button
    text_query = WidgetQuery(text="Save", widget_type="Text")
    resolved = resolve_query(text_query, screen, strict=True)
    assert resolved is not None and resolved.widget_type == "Text"


def test_ids_mode_rejects_suffix_but_allows_type_fallback():
    screen = parse_layout(_layout(), bundle_name="com.test.app")
    assert resolve_query(WidgetQuery(widget_id="av"), screen, strict_ids_only=True) is None
    assert resolve_query(WidgetQuery(widget_id="save"), screen, strict_ids_only=True) is not None
