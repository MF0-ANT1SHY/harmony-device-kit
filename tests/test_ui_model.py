from harmony_device_kit.ui_model import WidgetQuery, parse_layout, resolve_query


def _layout():
    return {
        "attributes": {
            "bounds": "[0,0][1080,2340]",
            "bundleName": "com.test.app",
            "pagePath": "pages/Index",
            "type": "r" + "oot",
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
    assert screen.observed_bundle == "com.test.app"
    assert len(screen.widgets) >= 1
    assert any(w.widget_type == "Button" and w.widget_id == "save" for w in screen.widgets)


def test_strict_resolution_requires_component_type():
    screen = parse_layout(_layout(), bundle_name="com.test.app")
    query = WidgetQuery(text="Save")
    assert resolve_query(query, screen, strict=True) is not None
    text_query = WidgetQuery(text="Save", widget_type="Text")
    resolved = resolve_query(text_query, screen, strict=True)
    assert resolved is not None and resolved.widget_type == "Text"


def test_ids_mode_rejects_suffix_but_allows_type_fallback():
    screen = parse_layout(_layout(), bundle_name="com.test.app")
    assert resolve_query(WidgetQuery(widget_id="av"), screen, strict_ids_only=True) is None
    assert resolve_query(WidgetQuery(widget_id="save"), screen, strict_ids_only=True) is not None


def test_strict_type_only_identity_excludes_labeled_neighbor():
    from harmony_device_kit.ui_model import Screen, Widget

    screen = Screen(
        page="pages/A",
        widgets=[
            Widget("Button", "", "Save", "", (0, 0, 10, 10), clickable=True),
            Widget("Button", "", "", "", (0, 20, 10, 30), clickable=True),
        ],
        bundle_name="b",
        observed_bundle="b",
    )
    unlabeled = WidgetQuery(widget_type="Button", page="pages/A", occurrence=0)
    resolved = resolve_query(unlabeled, screen, strict=True)
    assert resolved is not None and resolved.text == ""
    assert resolve_query(unlabeled, screen, strict=True).bounds == (0, 20, 10, 30)


def test_strict_text_only_identity_requires_no_id():
    from harmony_device_kit.ui_model import Screen, Widget

    screen = Screen(
        page="pages/A",
        widgets=[
            Widget("Button", "save_id", "Save", "", (0, 0, 10, 10), clickable=True),
            Widget("Button", "", "Save", "", (0, 20, 10, 30), clickable=True),
        ],
        bundle_name="b",
        observed_bundle="b",
    )
    query = WidgetQuery(text="Save", widget_type="Button", page="pages/A")
    assert resolve_query(query, screen, strict=True).widget_id == ""


def test_strict_id_selector_requires_matching_label_presence():
    from harmony_device_kit.ui_model import Screen, Widget

    screen = Screen(
        page="pages/A",
        widgets=[
            Widget("Button", "same", "Save", "", (0, 0, 10, 10), clickable=True),
            Widget("Button", "same", "", "", (0, 20, 10, 30), clickable=True),
        ],
        bundle_name="b",
        observed_bundle="b",
    )
    labeled = WidgetQuery(widget_id="same", widget_type="Button", text="Save")
    unlabeled = WidgetQuery(widget_id="same", widget_type="Button")
    assert resolve_query(labeled, screen, strict=True).text == "Save"
    assert resolve_query(unlabeled, screen, strict=True).text == ""


def test_generic_query_matches_labeled_id_bearing_widget():
    from harmony_device_kit.ui_model import Screen, Widget

    screen = Screen(
        page="pages/A",
        widgets=[
            Widget("Button", "save", "Save", "", (0, 0, 10, 10), clickable=True),
        ],
        bundle_name="b",
        observed_bundle="b",
    )
    query = WidgetQuery(widget_type="Button", generic=True)
    resolved = resolve_query(query, screen, strict=True, interactive_only=True)
    assert resolved is not None and resolved.widget_id == "save"


def test_interactive_filter_ignores_passive_label_collision():
    from harmony_device_kit.ui_model import Screen, Widget

    screen = Screen(
        page="pages/A",
        widgets=[
            Widget("Text", "", "Help", "", (0, 0, 10, 10)),
            Widget("Text", "", "Help", "", (0, 20, 10, 30), clickable=True),
        ],
        bundle_name="b",
        observed_bundle="b",
    )
    query = WidgetQuery(widget_type="Text", text="Help", occurrence=0)
    resolved = resolve_query(query, screen, strict=True, interactive_only=True)
    assert resolved is not None and resolved.clickable


def test_interaction_class_distinguishes_passive_and_clickable_labels():
    from harmony_device_kit.ui_model import Screen, Widget

    screen = Screen(
        page="pages/A",
        widgets=[
            Widget("Text", "", "Help", "", (0, 0, 10, 10)),
            Widget("Text", "", "Help", "", (0, 20, 10, 30), clickable=True),
        ],
        bundle_name="b",
        observed_bundle="b",
    )
    passive = WidgetQuery(widget_type="Text", text="Help", interactive=False)
    clickable = WidgetQuery(widget_type="Text", text="Help", interactive=True)
    assert resolve_query(passive, screen, strict=True).clickable is False
    assert resolve_query(clickable, screen, strict=True).clickable is True
    assert resolve_query(passive, screen, strict=True, interactive_only=True) is None
