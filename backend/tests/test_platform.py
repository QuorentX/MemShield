"""Platform utility tests."""

from app.utils.platform import check_platform_support, get_platform_name


def test_get_platform_name_nonempty():
    assert isinstance(get_platform_name(), str)
    assert len(get_platform_name()) > 0


def test_check_platform_support_linux_tuple():
    status = check_platform_support(("linux",))
    assert status.platform == get_platform_name()
    assert isinstance(status.supported, bool)
    assert status.message
