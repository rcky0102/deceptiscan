import os
from dotenv import load_dotenv
from supabase import create_client, Client

load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")
SUPABASE_SERVICE_KEY = os.getenv("SUPABASE_SERVICE_KEY")

if not SUPABASE_URL or not SUPABASE_KEY:
    raise RuntimeError("Supabase credentials are missing.")


def create_supabase_client(key: str | None = None) -> Client:
    """Create a fresh client.

    Auth flows use a dedicated client so a signed-in user's token is never
    shared across Flask requests.
    """
    return create_client(SUPABASE_URL, key or SUPABASE_KEY)


# Server-side data client. Prefer the service role key so trusted Flask
# handlers are not blocked by row level security; fall back to the public key.
supabase: Client = create_supabase_client(SUPABASE_SERVICE_KEY or SUPABASE_KEY)
