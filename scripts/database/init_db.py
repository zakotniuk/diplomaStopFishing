"""Инициализация базы данных для системы обнаружения фишинга"""

import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '../..'))

from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
import pandas as pd
from datetime import datetime

from configs.settings import settings
from src.utils.logger import setup_logger

logger = setup_logger("database_init")

# SQL для создания таблиц
CREATE_TABLES_SQL = """
-- Таблица для хранения результатов сканирования
CREATE TABLE IF NOT EXISTS scan_results (
    id SERIAL PRIMARY KEY,
    url TEXT NOT NULL,
    is_phishing BOOLEAN NOT NULL,
    probability FLOAT NOT NULL,
    confidence FLOAT NOT NULL,
    features_count INTEGER,
    model_version VARCHAR(50),
    scan_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    response_time_ms INTEGER,
    user_agent TEXT,
    remote_addr VARCHAR(45),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Индексы для оптимизации запросов
CREATE INDEX IF NOT EXISTS idx_scan_results_url ON scan_results(url);
CREATE INDEX IF NOT EXISTS idx_scan_results_timestamp ON scan_results(scan_timestamp);
CREATE INDEX IF NOT EXISTS idx_scan_results_phishing ON scan_results(is_phishing);

-- Таблица для хранения фидбэка пользователей
CREATE TABLE IF NOT EXISTS user_feedback (
    id SERIAL PRIMARY KEY,
    scan_result_id INTEGER REFERENCES scan_results(id),
    is_correct BOOLEAN NOT NULL,
    user_comment TEXT,
    feedback_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    user_id VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Таблица для мониторинга моделей
CREATE TABLE IF NOT EXISTS model_versions (
    id SERIAL PRIMARY KEY,
    model_name VARCHAR(100) NOT NULL,
    version VARCHAR(50) NOT NULL,
    accuracy FLOAT,
    f1_score FLOAT,
    roc_auc FLOAT,
    training_date DATE,
    features_count INTEGER,
    model_path TEXT,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Таблица для системных логов
CREATE TABLE IF NOT EXISTS system_logs (
    id SERIAL PRIMARY KEY,
    log_level VARCHAR(20) NOT NULL,
    logger_name VARCHAR(100),
    message TEXT NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    extra_data JSONB
);

-- Таблица для метрик производительности
CREATE TABLE IF NOT EXISTS performance_metrics (
    id SERIAL PRIMARY KEY,
    endpoint VARCHAR(100) NOT NULL,
    response_time_ms INTEGER NOT NULL,
    status_code INTEGER,
    request_count INTEGER DEFAULT 1,
    metric_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Таблица для известных фишинговых URL (из внешних источников)
CREATE TABLE IF NOT EXISTS known_phishing_urls (
    id SERIAL PRIMARY KEY,
    url TEXT NOT NULL UNIQUE,
    source VARCHAR(50) NOT NULL,  -- 'phishtank', 'openphish', 'manual'
    first_seen DATE,
    last_seen DATE,
    is_active BOOLEAN DEFAULT TRUE,
    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""

# SQL для создания представлений
CREATE_VIEWS_SQL = """
-- Представление для статистики сканирования
CREATE OR REPLACE VIEW scan_statistics AS
SELECT 
    DATE(scan_timestamp) as scan_date,
    COUNT(*) as total_scans,
    SUM(CASE WHEN is_phishing THEN 1 ELSE 0 END) as phishing_count,
    ROUND(100.0 * SUM(CASE WHEN is_phishing THEN 1 ELSE 0 END) / COUNT(*), 2) as phishing_rate,
    AVG(probability) as avg_probability,
    AVG(response_time_ms) as avg_response_time
FROM scan_results
GROUP BY DATE(scan_timestamp)
ORDER BY scan_date DESC;

-- Представление для точности модели
CREATE OR REPLACE VIEW model_accuracy AS
SELECT 
    f.scan_result_id,
    r.is_phishing as predicted,
    f.is_correct as actual,
    CASE 
        WHEN r.is_phishing = f.is_correct THEN 'correct'
        ELSE 'incorrect'
    END as prediction_status
FROM user_feedback f
JOIN scan_results r ON f.scan_result_id = r.id
WHERE f.is_correct IS NOT NULL;

-- Представление для топ фишинговых доменов
CREATE OR REPLACE VIEW top_phishing_domains AS
SELECT 
    SUBSTRING(url FROM 'https?://([^/]+)') as domain,
    COUNT(*) as phishing_count,
    AVG(probability) as avg_probability
FROM scan_results
WHERE is_phishing = TRUE
GROUP BY domain
ORDER BY phishing_count DESC
LIMIT 100;
"""


def init_database():
    """Инициализация базы данных"""
    try:
        # Создаем подключение к базе данных
        engine = create_engine(settings.database_url)
        
        logger.info(f"Подключение к базе данных: {settings.db_host}:{settings.db_port}/{settings.db_name}")
        
        # Создаем таблицы
        with engine.connect() as connection:
            logger.info("Создание таблиц...")
            connection.execute(text(CREATE_TABLES_SQL))
            connection.commit()
            
            logger.info("Создание представлений...")
            connection.execute(text(CREATE_VIEWS_SQL))
            connection.commit()
            
            logger.info("База данных успешно инициализирована!")
            
            # Выводим информацию о созданных таблицах
            result = connection.execute(text("""
                SELECT table_name 
                FROM information_schema.tables 
                WHERE table_schema = 'public'
                ORDER BY table_name;
            """))
            
            tables = [row[0] for row in result]
            logger.info(f"Создано таблиц: {len(tables)}")
            logger.info(f"Таблицы: {', '.join(tables)}")
            
        return True
        
    except SQLAlchemyError as e:
        logger.error(f"Ошибка при инициализации базы данных: {e}")
        return False
    except Exception as e:
        logger.error(f"Неожиданная ошибка: {e}")
        return False


def load_sample_data():
    """Загрузка тестовых данных"""
    try:
        engine = create_engine(settings.database_url)
        
        # Загрузка известных фишинговых URL
        sample_phishing_urls = [
            "http://example-phishing-1.tk/login",
            "http://secure-paypal-verify.ga/update",
            "http://bank-account-confirm.ml/verify",
            "http://amazon-security-alert.cf/credentials",
            "http://microsoft-account-recovery.gq/reset"
        ]
        
        with engine.connect() as connection:
            for url in sample_phishing_urls:
                connection.execute(
                    text("""
                    INSERT INTO known_phishing_urls (url, source, first_seen, is_active)
                    VALUES (:url, 'manual', CURRENT_DATE, TRUE)
                    ON CONFLICT (url) DO NOTHING
                    """),
                    {"url": url}
                )
            connection.commit()
            
        logger.info(f"Загружено {len(sample_phishing_urls)} тестовых фишинговых URL")
        
        # Добавление тестовой версии модели
        with engine.connect() as connection:
            connection.execute(
                text("""
                INSERT INTO model_versions 
                (model_name, version, accuracy, f1_score, roc_auc, training_date, features_count, model_path, is_active)
                VALUES 
                ('Random Forest', '1.0.0', 0.974, 0.956, 0.987, CURRENT_DATE, 25, './models/random_forest_model.joblib', TRUE)
                """)
            )
            connection.commit()
            
        logger.info("Добавлена тестовая версия модели")
        
        return True
        
    except Exception as e:
        logger.error(f"Ошибка при загрузке тестовых данных: {e}")
        return False


def check_database_health():
    """Проверка здоровья базы данных"""
    try:
        engine = create_engine(settings.database_url)
        
        with engine.connect() as connection:
            # Проверяем подключение
            result = connection.execute(text("SELECT 1"))
            row = result.fetchone()
            
            if row and row[0] == 1:
                logger.info("Подключение к базе данных: OK")
                
                # Проверяем наличие основных таблиц
                result = connection.execute(text("""
                    SELECT COUNT(*) 
                    FROM information_schema.tables 
                    WHERE table_schema = 'public'
                """))
                table_count = result.fetchone()[0]
                logger.info(f"Количество таблиц: {table_count}")
                
                return {
                    "status": "healthy",
                    "table_count": table_count,
                    "connection": "ok"
                }
            
    except Exception as e:
        logger.error(f"Проверка здоровья базы данных не удалась: {e}")
        return {
            "status": "unhealthy",
            "error": str(e)
        }
    
    return {"status": "unknown"}


def main():
    """Основная функция"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Инициализация базы данных')
    parser.add_argument('--sample-data', action='store_true', 
                       help='Загрузить тестовые данные')
    parser.add_argument('--check-health', action='store_true',
                       help='Проверить здоровье базы данных')
    parser.add_argument('--reset', action='store_true',
                       help='Сбросить базу данных (осторожно!)')
    
    args = parser.parse_args()
    
    if args.check_health:
        health = check_database_health()
        print(f"Статус базы данных: {health}")
        return
    
    if args.reset:
        confirm = input("Вы уверены, что хотите сбросить базу данных? (yes/no): ")
        if confirm.lower() != 'yes':
            print("Отменено")
            return
        
        try:
            engine = create_engine(settings.database_url)
            with engine.connect() as connection:
                # Удаляем все таблицы
                result = connection.execute(text("""
                    SELECT table_name 
                    FROM information_schema.tables 
                    WHERE table_schema = 'public'
                """))
                tables = [row[0] for row in result]
                
                for table in tables:
                    connection.execute(text(f"DROP TABLE IF EXISTS {table} CASCADE"))
                connection.commit()
                
                logger.warning(f"Удалено таблиц: {len(tables)}")
                print(f"База данных сброшена. Удалено таблиц: {len(tables)}")
                
        except Exception as e:
            logger.error(f"Ошибка при сбросе базы данных: {e}")
            return
    
    # Инициализация базы данных
    success = init_database()
    
    if success and args.sample_data:
        load_sample_data()
        print("Тестовые данные загружены")
    
    if success:
        print("База данных успешно инициализирована!")
    else:
        print("Ошибка при инициализации базы данных")
        sys.exit(1)


if __name__ == '__main__':
    main()