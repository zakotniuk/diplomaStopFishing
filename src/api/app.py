"""Основное приложение API для обнаружения фишинга"""

import time
from typing import Dict, Any
from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import prometheus_client
from prometheus_client import Counter, Histogram

from configs.settings import settings
from src.utils.logger import setup_logger
from src.features.url_extractor import URLFeatureExtractor
from src.models.predictor import PhishingPredictor

# Настройка логирования
logger = setup_logger(__name__)

# Создание Flask приложения
app = Flask(__name__)
app.config['SECRET_KEY'] = settings.app_secret_key

# Настройка CORS
if settings.enable_cors:
    CORS(app, origins=settings.cors_origins)

# Настройка rate limiting
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[f"{settings.rate_limit_per_minute}/minute"] if settings.enable_rate_limiting else []
)

# Prometheus метрики
REQUEST_COUNT = Counter('http_requests_total', 'Total HTTP Requests', ['method', 'endpoint', 'status'])
REQUEST_LATENCY = Histogram('http_request_duration_seconds', 'HTTP request latency', ['endpoint'])
PREDICTION_COUNT = Counter('phishing_predictions_total', 'Total phishing predictions', ['result'])

# Инициализация компонентов
feature_extractor = URLFeatureExtractor()
predictor = PhishingPredictor(settings.model_path, settings.feature_scaler_path)


@app.before_request
def before_request():
    """Логирование перед каждым запросом"""
    request.start_time = time.time()


@app.after_request
def after_request(response):
    """Логирование после каждого запроса"""
    # Логирование метрик
    if hasattr(request, 'start_time'):
        latency = time.time() - request.start_time
        REQUEST_LATENCY.labels(endpoint=request.endpoint).observe(latency)
    
    # Логирование запроса
    REQUEST_COUNT.labels(
        method=request.method,
        endpoint=request.endpoint,
        status=response.status_code
    ).inc()
    
    logger.info(
        f"{request.method} {request.path} - {response.status_code} - "
        f"{request.remote_addr} - {latency:.3f}s"
    )
    
    return response


@app.route('/api/v1/health', methods=['GET'])
def health_check():
    """Проверка здоровья системы"""
    try:
        # Проверка доступности модели
        model_status = predictor.check_model_health()
        
        health_status = {
            "status": "healthy",
            "timestamp": time.time(),
            "model": model_status,
            "version": "1.0.0",
            "environment": settings.app_env
        }
        return jsonify(health_status), 200
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return jsonify({"status": "unhealthy", "error": str(e)}), 500


@app.route('/api/v1/scan/url', methods=['POST'])
@limiter.limit("100/minute")
def scan_url():
    """Сканирование URL на фишинг"""
    try:
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({"error": "URL is required"}), 400
        
        url = data['url'].strip()
        
        # Валидация URL
        if len(url) > settings.max_url_length:
            return jsonify({"error": f"URL too long (max {settings.max_url_length} characters)"}), 400
        
        logger.info(f"Scanning URL: {url[:100]}...")
        
        # Извлечение признаков
        features = feature_extractor.extract(url)
        
        # Предсказание
        prediction = predictor.predict(features)
        
        # Обновление метрик
        result = "phishing" if prediction["is_phishing"] else "legitimate"
        PREDICTION_COUNT.labels(result=result).inc()
        
        # Формирование ответа
        response = {
            "url": url,
            "is_phishing": prediction["is_phishing"],
            "probability": prediction["probability"],
            "confidence": prediction["confidence"],
            "features_used": len(features),
            "explanations": prediction.get("explanations", []),
            "timestamp": time.time(),
            "model_version": prediction.get("model_version", "1.0")
        }
        
        logger.info(f"URL scan result: {result} (confidence: {prediction['confidence']:.2f})")
        
        return jsonify(response), 200
        
    except ValueError as e:
        logger.warning(f"Invalid URL: {e}")
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        logger.error(f"URL scan error: {e}")
        return jsonify({"error": "Internal server error"}), 500


@app.route('/api/v1/scan/email', methods=['POST'])
@limiter.limit("50/minute")
def scan_email():
    """Сканирование email на фишинг"""
    try:
        data = request.get_json()
        
        if not data or 'email_content' not in data:
            return jsonify({"error": "Email content is required"}), 400
        
        email_content = data['email_content']
        subject = data.get('subject', '')
        sender = data.get('sender', '')
        
        logger.info(f"Scanning email from: {sender[:50]}...")
        
        # TODO: Реализовать извлечение признаков из email
        # features = email_feature_extractor.extract(email_content, subject, sender)
        
        # Временная заглушка
        response = {
            "is_phishing": False,
            "probability": 0.1,
            "confidence": 0.9,
            "sender": sender,
            "subject": subject,
            "timestamp": time.time(),
            "note": "Email scanning not yet implemented"
        }
        
        return jsonify(response), 200
        
    except Exception as e:
        logger.error(f"Email scan error: {e}")
        return jsonify({"error": "Internal server error"}), 500


@app.route('/api/v1/metrics', methods=['GET'])
def metrics():
    """Метрики Prometheus"""
    return prometheus_client.generate_latest(), 200, {'Content-Type': 'text/plain'}


@app.route('/api/v1/stats', methods=['GET'])
def stats():
    """Статистика системы"""
    stats_data = {
        "total_predictions": {
            "phishing": PREDICTION_COUNT.labels(result="phishing")._value.get(),
            "legitimate": PREDICTION_COUNT.labels(result="legitimate")._value.get()
        },
        "requests_per_minute": settings.rate_limit_per_minute,
        "model_info": predictor.get_model_info(),
        "uptime": time.time() - app_start_time
    }
    return jsonify(stats_data), 200


@app.errorhandler(404)
def not_found(error):
    """Обработка 404 ошибок"""
    return jsonify({"error": "Endpoint not found"}), 404


@app.errorhandler(429)
def ratelimit_handler(error):
    """Обработка лимита запросов"""
    return jsonify({
        "error": "Rate limit exceeded",
        "message": "Too many requests. Please try again later."
    }), 429


if __name__ == '__main__':
    app_start_time = time.time()
    logger.info(f"Starting Phishing Detection API in {settings.app_env} mode")
    logger.info(f"Listening on {settings.app_host}:{settings.app_port}")
    
    app.run(
        host=settings.app_host,
        port=settings.app_port,
        debug=settings.app_debug,
        threaded=True
    )