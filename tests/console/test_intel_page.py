"""The Intel page looks an indicator up and shows the verdict."""


def test_intel_page_renders_result(client, store):
    response = client.get("/intel", params={"q": "8.8.8.8"})
    assert response.status_code == 200
    assert "clean" in response.text.lower() and "Google" in response.text


def test_intel_page_without_query_prompts(client):
    assert "Intel" in client.get("/intel").text
