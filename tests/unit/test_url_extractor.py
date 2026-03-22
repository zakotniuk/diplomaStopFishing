"""Тесты для модуля извлечения признаков из URL"""

import pytest
from src.features.url_extractor import URLFeatureExtractor, extract_url_features


def test_url_feature_extractor_initialization():
    """Тест инициализации экстрактора признаков"""
    extractor = URLFeatureExtractor()
    assert extractor is not None
    assert hasattr(extractor, 'suspicious_keywords')
    assert hasattr(extractor, 'suspicious_tlds')
    assert len(extractor.suspicious_keywords) > 0
    assert len(extractor.suspicious_tlds) > 0


def test_extract_basic_features():
    """Тест извлечения базовых признаков"""
    extractor = URLFeatureExtractor()
    
    # Тест с HTTPS URL
    url_https = "https://example.com/path"
    features = extractor._extract_basic_features(url_https)
    assert features['has_https'] == 1
    assert features['has_http'] == 0
    assert features['scheme'] == 'https'
    
    # Тест с HTTP URL
    url_http = "http://example.com"
    features = extractor._extract_basic_features(url_http)
    assert features['has_https'] == 0
    assert features['has_http'] == 1
    assert features['scheme'] == 'http'


def test_extract_length_features():
    """Тест извлечения признаков длины"""
    extractor = URLFeatureExtractor()
    
    url = "https://example.com/path/to/resource?param=value&another=test"
    features = extractor._extract_length_features(url)
    
    assert features['url_length'] == len(url)
    assert features['domain_length'] == len('example.com')
    assert features['path_length'] == len('/path/to/resource')
    assert features['query_length'] == len('param=value&another=test')
    assert features['num_params'] == 2


def test_extract_domain_features():
    """Тест извлечения признаков домена"""
    extractor = URLFeatureExtractor()
    
    # Тест с обычным доменом
    url = "https://sub.example.com"
    features = extractor._extract_domain_features(url)
    
    assert features['subdomain_count'] == 1
    assert features['has_subdomain'] == 1
    assert features['domain'] == 'example'
    assert features['suffix'] == 'com'
    assert features['is_ip_address'] == 0
    
    # Тест с IP адресом
    url_ip = "http://192.168.1.1"
    features = extractor._extract_domain_features(url_ip)
    assert features['is_ip_address'] == 1
    
    # Тест с подозрительным TLD
    url_suspicious = "http://example.tk"
    features = extractor._extract_domain_features(url_suspicious)
    assert features['suspicious_tld'] == 1


def test_extract_path_features():
    """Тест извлечения признаков пути"""
    extractor = URLFeatureExtractor()
    
    # Тест с параметрами
    url = "https://example.com/path/to/file.html?redirect=true&data=test"
    features = extractor._extract_path_features(url)
    
    assert features['num_dirs'] == 2  # /path/to/
    assert features['has_file_extension'] == 1
    assert features['has_suspicious_params'] == 1  # redirect параметр
    
    # Тест с HEX кодированием
    url_hex = "https://example.com/%20test"
    features = extractor._extract_path_features(url_hex)
    assert features['hex_url'] == 1


def test_extract_network_features():
    """Тест извлечения сетевых признаков"""
    extractor = URLFeatureExtractor()
    
    # Тест с короткой ссылкой
    url_short = "https://bit.ly/abc123"
    features = extractor._extract_network_features(url_short)
    assert features['is_shortener'] == 1
    
    # DNS resolution тест (может не работать без сети)
    url_normal = "https://example.com"
    features = extractor._extract_network_features(url_normal)
    # Не проверяем конкретное значение, так как зависит от сети
    assert 'dns_resolved' in features


def test_extract_security_features():
    """Тест извлечения признаков безопасности"""
    extractor = URLFeatureExtractor()
    
    # Тест с HTTPS
    url_https = "https://example.com"
    features = extractor._extract_security_features(url_https)
    assert features['has_ssl'] == 1
    
    # Тест с HTTP
    url_http = "http://example.com"
    features = extractor._extract_security_features(url_http)
    assert features['has_ssl'] == 0
    
    # WHOIS информация (может не работать без интернета)
    assert 'domain_age_days' in features
    assert 'is_new_domain' in features


def test_extract_semantic_features():
    """Тест извлечения семантических признаков"""
    extractor = URLFeatureExtractor()
    
    # Тест с подозрительными ключевыми словами
    url_suspicious = "https://example.com/login/verify/account"
    features = extractor._extract_semantic_features(url_suspicious)
    assert features['suspicious_keywords'] >= 3  # login, verify, account
    
    # Тест с брендом
    url_brand = "https://paypal.com/security"
    features = extractor._extract_semantic_features(url_brand)
    assert features['brand_in_url'] == 1
    
    # Тест энтропии
    assert 'url_entropy' in features


def test_full_extraction():
    """Тест полного извлечения признаков"""
    extractor = URLFeatureExtractor()
    
    test_urls = [
        "https://example.com",
        "http://192.168.1.1/path",
        "https://bit.ly/short",
        "http://phishing-site.tk/login"
    ]
    
    for url in test_urls:
        features = extractor.extract(url)
        
        # Проверяем, что извлечены основные признаки
        assert 'url_length' in features
        assert 'has_https' in features
        assert 'has_http' in features
        assert 'domain_length' in features
        
        # Проверяем, что признаки имеют правильные типы
        assert isinstance(features['url_length'], int)
        assert isinstance(features['has_https'], (int, float))
        assert isinstance(features['has_http'], (int, float))


def test_extract_url_features_function():
    """Тест функции быстрого извлечения признаков"""
    url = "https://example.com/test"
    features = extract_url_features(url)
    
    assert features is not None
    assert isinstance(features, dict)
    assert len(features) > 0


def test_error_handling():
    """Тест обработки ошибок"""
    extractor = URLFeatureExtractor()
    
    # Тест с пустым URL
    features = extractor.extract("")
    assert 'error_occurred' in features or features['url_length'] == 0
    
    # Тест с некорректным URL
    features = extractor.extract("not-a-valid-url")
    assert 'url_length' in features


def test_feature_consistency():
    """Тест консистентности признаков для одинаковых URL"""
    extractor = URLFeatureExtractor()
    url = "https://example.com/path"
    
    features1 = extractor.extract(url)
    features2 = extractor.extract(url)
    
    # Проверяем, что признаки одинаковы для одного URL
    for key in features1:
        if key not in ['domain_age_days']:  # Исключаем изменяющиеся признаки
            assert features1[key] == features2[key], f"Feature {key} differs"


if __name__ == '__main__':
    pytest.main([__file__, '-v'])