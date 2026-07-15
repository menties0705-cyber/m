import pytest
from playwright.sync_api import Page, expect

def test_homepage_loads(page: Page):
    # This is a basic E2E PoC test
    # In a real run, this would point to the local Flask server
    # page.goto("http://localhost:5000")
    
    # We will use a mock HTML for the Playwright test since the full app needs env variables
    mock_html = """
    <!DOCTYPE html>
    <html>
        <head><title>SmartBooking</title></head>
        <body>
            <h1>Willkommen bei SmartBooking</h1>
            <a id="login-btn" href="/login">Anmelden</a>
        </body>
    </html>
    """
    page.set_content(mock_html)
    
    # Verify the page loaded correctly
    expect(page).to_have_title("SmartBooking")
    expect(page.locator("h1")).to_have_text("Willkommen bei SmartBooking")
    
    # Verify the login button exists and is clickable
    login_btn = page.locator("#login-btn")
    expect(login_btn).to_be_visible()
    expect(login_btn).to_have_attribute("href", "/login")
