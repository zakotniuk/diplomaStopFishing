"""Настройка логирования для системы обнаружения фишинга"""

import logging
import sys
from logging.handlers import RotatingFileHandler
from typing import Optional
import structlog
from datetime import datetime
import os

from configs.settings import settings


def setup_logger(name: str = None, log_file: Optional[str] = None) -> structlog.BoundLogger:
    """
    Настройка структурированного логирования
    
    Args:
        name: Имя логгера
        log_file: Путь к файлу логов (если None, используется настройка из конфига)
    
    Returns:
        Настроенный логгер
    """
    if log_file is None:
        log_file = settings.log_file
    
    # Создаем директорию для логов, если не существует
    log_dir = os.path.dirname(log_file)
    if log_dir and not os.path.exists(log_dir):
        os.makedirs(log_dir, exist_ok=True)
    
    # Настройка стандартного logging
    logger = logging.getLogger(name or __name__)
    logger.setLevel(getattr(logging, settings.log_level.upper()))
    
    # Очистка существующих обработчиков
    logger.handlers.clear()
    
    # Форматтер для стандартного logging
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    # Обработчик для консоли
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    console_handler.setLevel(getattr(logging, settings.log_level.upper()))
    logger.addHandler(console_handler)
    
    # Обработчик для файла (с ротацией)
    if log_file:
        file_handler = RotatingFileHandler(
            log_file,
            maxBytes=10 * 1024 * 1024,  # 10 MB
            backupCount=5
        )
        file_handler.setFormatter(formatter)
        file_handler.setLevel(logging.INFO)
        logger.addHandler(file_handler)
    
    # Настройка structlog
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.UnicodeDecoder(),
            structlog.processors.JSONRenderer()  # JSON формат для структурированных логов
        ],
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )
    
    return structlog.get_logger(name or __name__)


class RequestLogger:
    """Класс для логирования HTTP запросов"""
    
    def __init__(self, logger: structlog.BoundLogger = None):
        self.logger = logger or setup_logger("request_logger")
    
    def log_request(self, request_data: dict):
        """Логирование входящего запроса"""
        log_data = {
            "type": "request",
            "method": request_data.get("method"),
            "path": request_data.get("path"),
            "remote_addr": request_data.get("remote_addr"),
            "user_agent": request_data.get("user_agent", "")[:100],
            "timestamp": datetime.now().isoformat()
        }
        
        self.logger.info("HTTP request", **log_data)
    
    def log_response(self, request_data: dict, response_data: dict, duration: float):
        """Логирование ответа"""
        log_data = {
            "type": "response",
            "method": request_data.get("method"),
            "path": request_data.get("path"),
            "status_code": response_data.get("status_code"),
            "duration_ms": round(duration * 1000, 2),
            "remote_addr": request_data.get("remote_addr"),
            "timestamp": datetime.now().isoformat()
        }
        
        level = "info" if response_data.get("status_code", 500) < 400 else "warning"
        getattr(self.logger, level)("HTTP response", **log_data)
    
    def log_prediction(self, url: str, prediction: dict, features_count: int):
        """Логирование предсказания"""
        # Маскируем чувствительные данные в URL
        safe_url = url[:100] + "..." if len(url) > 100 else url
        
        log_data = {
            "type": "prediction",
            "url": safe_url,
            "is_phishing": prediction.get("is_phishing"),
            "probability": round(prediction.get("probability", 0), 3),
            "confidence": round(prediction.get("confidence", 0), 2),
            "features_count": features_count,
            "model_version": prediction.get("model_version"),
            "timestamp": datetime.now().isoformat()
        }
        
        self.logger.info("Phishing prediction", **log_data)


class ModelLogger:
    """Класс для логирования работы ML моделей"""
    
    def __init__(self, logger: structlog.BoundLogger = None):
        self.logger = logger or setup_logger("model_logger")
    
    def log_training_start(self, model_type: str, dataset_size: int):
        """Логирование начала обучения модели"""
        self.logger.info(
            "Model training started",
            model_type=model_type,
            dataset_size=dataset_size,
            timestamp=datetime.now().isoformat()
        )
    
    def log_training_complete(self, model_type: str, metrics: dict, duration: float):
        """Логирование завершения обучения"""
        self.logger.info(
            "Model training completed",
            model_type=model_type,
            accuracy=round(metrics.get("accuracy", 0), 4),
            f1_score=round(metrics.get("f1", 0), 4),
            auc=round(metrics.get("auc", 0), 4),
            duration_min=round(duration / 60, 2),
            timestamp=datetime.now().isoformat()
        )
    
    def log_model_load(self, model_path: str, success: bool, error: str = None):
        """Логирование загрузки модели"""
        log_data = {
            "model_path": model_path,
            "success": success,
            "timestamp": datetime.now().isoformat()
        }
        
        if error:
            log_data["error"] = error
            
        level = "info" if success else "error"
        getattr(self.logger, level)("Model loaded", **log_data)
    
    def log_prediction_stats(self, predictions_count: int, phishing_count: int):
        """Логирование статистики предсказаний"""
        if predictions_count > 0:
            phishing_rate = (phishing_count / predictions_count) * 100
            self.logger.info(
                "Prediction statistics",
                total_predictions=predictions_count,
                phishing_count=phishing_count,
                phishing_rate=round(phishing_rate, 2),
                timestamp=datetime.now().isoformat()
            )


# Глобальные экземпляры логгеров
request_logger = RequestLogger()
model_logger = ModelLogger()

# Быстрая функция для получения логгера
def get_logger(name: str = None) -> structlog.BoundLogger:
    """Получить настроенный логгер"""
    return setup_logger(name)