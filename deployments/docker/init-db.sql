-- Инициализация базы данных для системы обнаружения фишинга
-- Создается при первом запуске PostgreSQL контейнера

-- Создаем расширения
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Таблица пользователей (для будущего использования)
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255) UNIQUE NOT NULL,
    username VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    is_admin BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login_at TIMESTAMP
);

-- Таблица API ключей
CREATE TABLE IF NOT EXISTS api_keys (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    key_hash VARCHAR(255) UNIQUE NOT NULL,
    name VARCHAR(100) NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    rate_limit_per_minute INTEGER DEFAULT 100,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,
    last_used_at TIMESTAMP
);

-- Таблица результатов сканирования
CREATE TABLE IF NOT EXISTS scan_results (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    api_key_id UUID REFERENCES api_keys(id) ON DELETE SET NULL,
    
    -- Данные запроса
    url TEXT,
    email_content TEXT,
    request_type VARCHAR(20) CHECK (request_type IN ('url', 'email', 'api')),
    
    -- Результаты
    is_phishing BOOLEAN NOT NULL,
    probability FLOAT NOT NULL CHECK (probability >= 0 AND probability <= 1),
    confidence FLOAT NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    
    -- Метаданные
    features_count INTEGER,
    model_version VARCHAR(50),
    processing_time_ms INTEGER,
    
    -- Сетевые данные
    user_agent TEXT,
    remote_addr VARCHAR(45),
    
    -- Временные метки
    scan_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Таблица фидбэка пользователей
CREATE TABLE IF NOT EXISTS user_feedback (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_result_id UUID REFERENCES scan_results(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    
    is_correct BOOLEAN NOT NULL,
    user_comment TEXT,
    
    feedback_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Таблица моделей ML
CREATE TABLE IF NOT EXISTS model_versions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    
    model_name VARCHAR(100) NOT NULL,
    version VARCHAR(50) NOT NULL,
    
    -- Метрики
    accuracy FLOAT,
    precision FLOAT,
    recall FLOAT,
    f1_score FLOAT,
    roc_auc FLOAT,
    
    -- Информация о данных
    training_samples INTEGER,
    features_count INTEGER,
    class_distribution JSONB,
    
    -- Файлы
    model_path TEXT NOT NULL,
    scaler_path TEXT,
    feature_names JSONB,
    
    -- Статус
    is_active BOOLEAN DEFAULT FALSE,
    is_production BOOLEAN DEFAULT FALSE,
    
    -- Временные метки
    training_date DATE NOT NULL,
    deployed_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Таблица известных фишинговых URL
CREATE TABLE IF NOT EXISTS known_phishing_urls (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    
    url TEXT NOT NULL,
    url_hash VARCHAR(64) GENERATED ALWAYS AS (encode(sha256(url::bytea), 'hex')) STORED,
    
    source VARCHAR(50) NOT NULL CHECK (source IN ('phishtank', 'openphish', 'manual', 'system')),
    
    -- Временные метки
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    -- Статус
    is_active BOOLEAN DEFAULT TRUE,
    confidence_score FLOAT CHECK (confidence_score >= 0 AND confidence_score <= 1),
    
    -- Дополнительная информация
    domain VARCHAR(255),
    reason TEXT,
    tags JSONB
);

-- Таблица системных логов
CREATE TABLE IF NOT EXISTS system_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    
    log_level VARCHAR(20) NOT NULL CHECK (log_level IN ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL')),
    logger_name VARCHAR(100),
    
    message TEXT NOT NULL,
    extra_data JSONB,
    
    -- Контекст
    request_id VARCHAR(100),
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    api_key_id UUID REFERENCES api_keys(id) ON DELETE SET NULL,
    
    -- Сетевые данные
    remote_addr VARCHAR(45),
    user_agent TEXT,
    
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Таблица метрик производительности
CREATE TABLE IF NOT EXISTS performance_metrics (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    
    endpoint VARCHAR(100) NOT NULL,
    method VARCHAR(10) NOT NULL,
    
    response_time_ms INTEGER NOT NULL,
    status_code INTEGER,
    
    -- Агрегированные данные
    request_count INTEGER DEFAULT 1,
    error_count INTEGER DEFAULT 0,
    
    metric_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Таблица для retraining
CREATE TABLE IF NOT EXISTS retraining_queue (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    
    scan_result_id UUID REFERENCES scan_results(id) ON DELETE CASCADE,
    user_feedback_id UUID REFERENCES user_feedback(id) ON DELETE CASCADE,
    
    priority INTEGER DEFAULT 1 CHECK (priority >= 1 AND priority <= 10),
    status VARCHAR(20) DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'completed', 'failed')),
    
    error_message TEXT,
    
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    processed_at TIMESTAMP,
    completed_at TIMESTAMP
);

-- Индексы для оптимизации

-- Для scan_results
CREATE INDEX IF NOT EXISTS idx_scan_results_user_id ON scan_results(user_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_api_key_id ON scan_results(api_key_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_is_phishing ON scan_results(is_phishing);
CREATE INDEX IF NOT EXISTS idx_scan_results_scan_timestamp ON scan_results(scan_timestamp);
CREATE INDEX IF NOT EXISTS idx_scan_results_url_hash ON scan_results USING hash(url);

-- Для known_phishing_urls
CREATE UNIQUE INDEX IF NOT EXISTS idx_known_phishing_urls_url ON known_phishing_urls(url);
CREATE INDEX IF NOT EXISTS idx_known_phishing_urls_url_hash ON known_phishing_urls(url_hash);
CREATE INDEX IF NOT EXISTS idx_known_phishing_urls_domain ON known_phishing_urls(domain);
CREATE INDEX IF NOT EXISTS idx_known_phishing_urls_is_active ON known_phishing_urls(is_active);
CREATE INDEX IF NOT EXISTS idx_known_phishing_urls_first_seen ON known_phishing_urls(first_seen);

-- Для system_logs
CREATE INDEX IF NOT EXISTS idx_system_logs_timestamp ON system_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_system_logs_log_level ON system_logs(log_level);
CREATE INDEX IF NOT EXISTS idx_system_logs_user_id ON system_logs(user_id);

-- Для performance_metrics
CREATE INDEX IF NOT EXISTS idx_performance_metrics_timestamp ON performance_metrics(metric_timestamp);
CREATE INDEX IF NOT EXISTS idx_performance_metrics_endpoint ON performance_metrics(endpoint);

-- Для user_feedback
CREATE INDEX IF NOT EXISTS idx_user_feedback_scan_result_id ON user_feedback(scan_result_id);
CREATE INDEX IF NOT EXISTS idx_user_feedback_user_id ON user_feedback(user_id);

-- Для retraining_queue
CREATE INDEX IF NOT EXISTS idx_retraining_queue_status ON retraining_queue(status);
CREATE INDEX IF NOT EXISTS idx_retraining_queue_priority ON retraining_queue(priority);
CREATE INDEX IF NOT EXISTS idx_retraining_queue_created_at ON retraining_queue(created_at);

-- Представления для аналитики

CREATE OR REPLACE VIEW scan_statistics_daily AS
SELECT 
    DATE(scan_timestamp) as scan_date,
    COUNT(*) as total_scans,
    COUNT(DISTINCT user_id) as unique_users,
    SUM(CASE WHEN is_phishing THEN 1 ELSE 0 END) as phishing_count,
    ROUND(100.0 * SUM(CASE WHEN is_phishing THEN 1 ELSE 0 END) / COUNT(*), 2) as phishing_rate,
    AVG(probability) as avg_probability,
    AVG(confidence) as avg_confidence,
    AVG(processing_time_ms) as avg_processing_time
FROM scan_results
GROUP BY DATE(scan_timestamp)
ORDER BY scan_date DESC;

CREATE OR REPLACE VIEW model_performance AS
SELECT 
    model_version,
    COUNT(*) as predictions_count,
    ROUND(100.0 * SUM(CASE WHEN is_phishing THEN 1 ELSE 0 END) / COUNT(*), 2) as phishing_rate,
    AVG(probability) as avg_probability,
    AVG(confidence) as avg_confidence,
    MIN(scan_timestamp) as first_prediction,
    MAX(scan_timestamp) as last_prediction
FROM scan_results
WHERE model_version IS NOT NULL
GROUP BY model_version
ORDER BY predictions_count DESC;

CREATE OR REPLACE VIEW user_feedback_accuracy AS
SELECT 
    sr.model_version,
    COUNT(*) as feedback_count,
    SUM(CASE WHEN uf.is_correct THEN 1 ELSE 0 END) as correct_count,
    ROUND(100.0 * SUM(CASE WHEN uf.is_correct THEN 1 ELSE 0 END) / COUNT(*), 2) as accuracy_percentage
FROM user_feedback uf
JOIN scan_results sr ON uf.scan_result_id = sr.id
WHERE uf.is_correct IS NOT NULL
GROUP BY sr.model_version
ORDER BY feedback_count DESC;

CREATE OR REPLACE VIEW top_phishing_domains AS
SELECT 
    CASE 
        WHEN url ~ 'https?://([^/]+)' THEN substring(url from 'https?://([^/]+)')
        ELSE 'unknown'
    END as domain,
    COUNT(*) as phishing_count,
    AVG(probability) as avg_probability,
    MIN(scan_timestamp) as first_seen,
    MAX(scan_timestamp) as last_seen
FROM scan_results
WHERE is_phishing = TRUE
GROUP BY domain
ORDER BY phishing_count DESC
LIMIT 100;

-- Триггеры

-- Автоматическое обновление updated_at
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

CREATE TRIGGER update_users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- Триггер для обновления last_seen в known_phishing_urls
CREATE OR REPLACE FUNCTION update_last_seen()
RETURNS TRIGGER AS $$
BEGIN
    UPDATE known_phishing_urls 
    SET last_seen = CURRENT_TIMESTAMP
    WHERE url = NEW.url;
    RETURN NEW;
END;
$$ language 'plpgsql';

CREATE TRIGGER update_phishing_url_last_seen AFTER INSERT ON scan_results
    FOR EACH ROW 
    WHEN (NEW.is_phishing = TRUE)
    EXECUTE FUNCTION update_last_seen();

-- Создаем тестового пользователя (только для разработки)
INSERT INTO users (email, username, password_hash, is_admin)
VALUES (
    'admin@phishing-detection.com',
    'admin',
    crypt('admin123', gen_salt('bf')),
    TRUE
)
ON CONFLICT (email) DO NOTHING;

-- Создаем тестовый API ключ
INSERT INTO api_keys (user_id, key_hash, name, rate_limit_per_minute)
SELECT 
    id,
    crypt('test-api-key-123', gen_salt('bf')),
    'Test API Key',
    1000
FROM users 
WHERE email = 'admin@phishing-detection.com'
ON CONFLICT DO NOTHING;

-- Добавляем тестовые фишинговые URL
INSERT INTO known_phishing_urls (url, source, domain, confidence_score, reason)
VALUES 
    ('http://secure-paypal-verify.tk/login', 'manual', 'secure-paypal-verify.tk', 0.95, 'Fake PayPal login'),
    ('http://bank-account-update.ga/confirm', 'manual', 'bank-account-update.ga', 0.90, 'Fake bank website'),
    ('http://amazon-security-alert.cf/credentials', 'manual', 'amazon-security-alert.cf', 0.85, 'Fake Amazon security alert'),
    ('http://microsoft-account-recovery.gq/reset', 'manual', 'microsoft-account-recovery.gq', 0.88, 'Fake Microsoft recovery'),
    ('http://apple-id-verify.ml/authenticate', 'manual', 'apple-id-verify.ml', 0.92, 'Fake Apple ID verification')
ON CONFLICT (url) DO NOTHING;

-- Добавляем тестовую версию модели
INSERT INTO model_versions (
    model_name,
    version,
    accuracy,
    f1_score,
    roc_auc,
    training_samples,
    features_count,
    model_path,
    scaler_path,
    is_active,
    is_production,
    training_date
)
VALUES (
    'Random Forest',
    '1.0.0',
    0.974,
    0.956,
    0.987,
    10000,
    25,
    '/app/models/random_forest_model.joblib',
    '/app/models/feature_scaler.joblib',
    TRUE,
    TRUE,
    CURRENT_DATE
)
ON CONFLICT DO NOTHING;

-- Комментарии к таблицам
COMMENT ON TABLE users IS 'Пользователи системы';
COMMENT ON TABLE api_keys IS 'API ключи для доступа';
COMMENT ON TABLE scan_results IS 'Результаты сканирования на фишинг';
COMMENT ON TABLE user_feedback IS 'Фидбэк пользователей о корректности предсказаний';
COMMENT ON TABLE model_versions IS 'Версии ML моделей и их метрики';
COMMENT ON TABLE known_phishing_urls IS 'Известные фишинговые URL из различных источников';
COMMENT ON TABLE system_logs IS 'Системные логи приложения';
COMMENT ON TABLE performance_metrics IS 'Метрики производительности API';
COMMENT ON TABLE retraining_queue IS 'Очередь для переобучения моделей на основе фидбэка';

-- Логируем создание базы данных
INSERT INTO system_logs (log_level, logger_name, message)
VALUES ('INFO', 'database', 'Database initialized successfully');

-- Выводим информацию о созданных таблицах
DO $$
DECLARE
    table_count INTEGER;
BEGIN
    SELECT COUNT(*) INTO table_count 
    FROM information_schema.tables 
    WHERE table_schema = 'public';
    
    RAISE NOTICE 'Database initialized. Created % tables.', table_count;
END $$;