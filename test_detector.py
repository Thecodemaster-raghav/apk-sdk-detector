from detector import prefix_of, discover, extract_names

def test_prefix_of():
    assert prefix_of(b"Lorg/json/JSONArray;") == b'org/json'
    assert prefix_of(b"Lcom/squareup/okhttp3/Call;") == b'com/squareup/okhttp3'
    assert prefix_of(b"La;") == b'(obfuscated)'
    assert prefix_of(b"Lcom/Foo;") == b"com"

def test_extract_names():
    assert extract_names(b"\x00LLcom/foo/Bar;\x00La;") == [b'Lcom/foo/Bar;', b'La;']