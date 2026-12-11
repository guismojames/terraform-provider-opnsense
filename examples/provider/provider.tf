provider "opnsense" {
  uri = "https://opnsense.example.com"

  # Prefer environment variables for credentials:
  #   OPNSENSE_API_KEY / OPNSENSE_API_SECRET
  # api_key    = "..."
  # api_secret = "..."
}
