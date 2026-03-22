"""Конфигурация приложения"""

import os
from typing import Optional
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Настройки приложения"""
    
    # Конфигурация базы данных
    db_host: str = os.getenv("DB_HOST", "localhost")
    db_port: int = int(os.getenv("DB_PORT", "5432"))
    db_name: str = os.getenv("DB_NAME", "phishing_detection")
    db_user: str = os.getenv("DB_USER", "postgres")
    db_password: str = os.getenv("DB_PASSWORD", "postgres")
    
    # Настройки приложения
    app_env: str = os.getenv("APP_ENV", "development")
    app_debug: bool = os.getenv("APP_DEBUG", "True").lower() == "true"
    app_host: str = os.getenv("APP_HOST", "0.0.0.0")
    app_port: int = int(os.getenv("APP_PORT", "5000"))
    app_secret_key: str = os.getenv("APP_SECRET_KEY", "dev-secret-key-change-in-production")
    
    # ML модели
    model_path: str = os.getenv("MODEL_PATH", "./models/random_forest_model.joblib")
    feature_scaler_path: str = os.getenv("FEATURE_SCALER_PATH", "./models/feature_scaler.joblib")
    
    # Внешние API
    phishtank_api_key: Optional[str] = os.getenv("PHISHTANK_API_KEY")
    google_safe_browsing_api_key: Optional[str] = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
    virustotal_api_key: Optional[str] = os.getenv("VIRUSTOTAL_API_KEY")
    
    # Лимиты и таймауты
    request_timeout: int = int(os.getenv("REQUEST_TIMEOUT", "5"))
    rate_limit_per_minute: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "1000"))
    max_url_length: int = int(os.getenv("MAX_URL_LENGTH", "2048"))
    
    # Логирование
    log_level: str = os.getenv("LOG_LEVEL", "INFO")
    log_file: str = os.getenv("LOG_FILE", "./logs/app.log")
    
    # Мониторинг
    prometheus_port: int = int(os.getenv("PROMETHEUS_PORT", "9090"))
    health_check_interval: int = int(os.getenv("HEALTH_CHECK_INTERVAL", "30"))
    
    # Retraining
    retrain_interval_hours: int = int(os.getenv("RETRAIN_INTERVAL_HOURS", "24"))
    min_samples_for_retrain: int = int(os.getenv("MIN_SAMPLES_FOR_RETRAIN", "1000"))
    
    # Безопасность
    enable_rate_limiting: bool = os.getenv("ENABLE_RATE_LIMITING", "True").lower() == "true"
    enable_cors: bool = os.getenv("ENABLE_CORS", "True").lower() == "true"
    cors_origins: list = os.getenv("CORS_ORIGINS", "http://localhost:3000,http://localhost:8080").split(",")
    
    @property
    def database_url(self) -> str:
        """Получить URL для подключения к базе данных"""
        return f"postgresql://{self.db_user}:{self.db_password}@{self.db_host}:{self.db_port}/{self.db_name}"
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


# Глобальный экземпляр настроек
settings = Settings()