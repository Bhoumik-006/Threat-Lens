from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    mongodb_url: str = "mongodb://localhost:27017"
    mongodb_database: str = "threatlens"
    otx_api_key: str = ""
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    misp_url: str = ""
    misp_api_key: str = ""
    misp_verify_ssl: bool = True
    refresh_interval_hours: int = 6
    otx_lookback_hours: int = 24

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
