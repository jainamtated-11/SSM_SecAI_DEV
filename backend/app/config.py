from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "sqlite:///./data/secai.db"
    secret_key: str = "change-me"
    wazuh_api_url: str = "https://192.168.56.2:55000"
    wazuh_api_user: str = "wazuh"
    wazuh_api_password: str = ""
    wazuh_indexer_url: str = "https://192.168.56.2:9200"
    wazuh_indexer_user: str = "admin"
    wazuh_indexer_password: str = ""
    admin_username: str = "admin"
    admin_password: str = "SecAi@2025"
    access_token_expire_minutes: int = 60

    # ── Phase 3 scoring engine ──────────────────────────────────────
    # Band thresholds (alert score -> band)
    score_band_critical: int = 80
    score_band_high: int = 60
    score_band_medium: int = 30

    # Control priority
    priority_window_hours: int = 24
    priority_default_no_alerts: int = 50  # fallback when no alerts ever

    # Asset component points
    asset_points_low: int = 0
    asset_points_medium: int = 10
    asset_points_high: int = 20
    asset_points_critical: int = 30

    # Threat component points
    threat_points_no_mitre: int = 0
    threat_points_mitre_low: int = 15
    threat_points_mitre_high: int = 40

    class Config:
        env_file = ".env"


settings = Settings()
