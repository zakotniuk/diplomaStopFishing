"""Извлечение признаков из URL для обнаружения фишинга"""

import re
import tldextract
import ipaddress
from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, Optional
import whois
from datetime import datetime
import socket
import ssl
import hashlib

from src.utils.logger import setup_logger

logger = setup_logger(__name__)


class URLFeatureExtractor:
    """Класс для извлечения признаков из URL"""
    
    def __init__(self):
        self.suspicious_keywords = [
            'login', 'signin', 'verify', 'account', 'banking', 'paypal',
            'secure', 'update', 'confirm', 'password', 'credential',
            'urgent', 'alert', 'warning', 'important', 'immediate'
        ]
        
        self.suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top']
        
        # Регулярные выражения для обнаружения подозрительных паттернов
        self.ip_pattern = re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')
        self.hex_pattern = re.compile(r'%[0-9a-fA-F]{2}')
        self.shortener_pattern = re.compile(r'(bit\.ly|goo\.gl|tinyurl|t\.co|ow\.ly|is\.gd|buff\.ly)')
        
    def extract(self, url: str) -> Dict[str, Any]:
        """Извлечь все признаки из URL"""
        features = {}
        
        try:
            # Базовые признаки URL
            features.update(self._extract_basic_features(url))
            
            # Признаки длины
            features.update(self._extract_length_features(url))
            
            # Признаки домена
            features.update(self._extract_domain_features(url))
            
            # Признаки пути и параметров
            features.update(self._extract_path_features(url))
            
            # Сетевые признаки
            features.update(self._extract_network_features(url))
            
            # Признаки безопасности
            features.update(self._extract_security_features(url))
            
            # Семантические признаки
            features.update(self._extract_semantic_features(url))
            
            logger.debug(f"Extracted {len(features)} features from URL")
            
        except Exception as e:
            logger.error(f"Error extracting features from URL {url}: {e}")
            # Возвращаем минимальный набор признаков при ошибке
            features = self._get_minimal_features(url)
        
        return features
    
    def _extract_basic_features(self, url: str) -> Dict[str, Any]:
        """Извлечь базовые признаки URL"""
        features = {}
        
        # Проверка на наличие протокола
        features['has_https'] = 1 if url.startswith('https://') else 0
        features['has_http'] = 1 if url.startswith('http://') else 0
        
        # Парсинг URL
        parsed = urlparse(url)
        
        # Признаки схемы
        features['scheme'] = parsed.scheme if parsed.scheme else 'none'
        
        return features
    
    def _extract_length_features(self, url: str) -> Dict[str, Any]:
        """Извлечь признаки, связанные с длиной"""
        features = {}
        
        features['url_length'] = len(url)
        features['domain_length'] = len(urlparse(url).netloc) if urlparse(url).netloc else 0
        
        # Длина пути
        path = urlparse(url).path
        features['path_length'] = len(path)
        
        # Длина параметров запроса
        query = urlparse(url).query
        features['query_length'] = len(query)
        
        # Количество параметров
        if query:
            params = parse_qs(query)
            features['num_params'] = len(params)
        else:
            features['num_params'] = 0
        
        return features
    
    def _extract_domain_features(self, url: str) -> Dict[str, Any]:
        """Извлечь признаки домена"""
        features = {}
        
        parsed = urlparse(url)
        domain = parsed.netloc
        
        if not domain:
            return features
        
        # Извлечение информации о домене
        extracted = tldextract.extract(url)
        
        features['subdomain_count'] = extracted.subdomain.count('.') + 1 if extracted.subdomain else 0
        features['has_subdomain'] = 1 if extracted.subdomain else 0
        
        # Доменные признаки
        features['domain'] = extracted.domain
        features['suffix'] = extracted.suffix
        
        # Проверка на IP адрес в домене
        features['is_ip_address'] = 1 if self.ip_pattern.match(domain) else 0
        
        # Проверка на подозрительные TLD
        features['suspicious_tld'] = 1 if any(tld in extracted.suffix for tld in self.suspicious_tlds) else 0
        
        # Количество дефисов в домене
        features['num_hyphens'] = domain.count('-')
        
        # Количество цифр в домене
        features['num_digits'] = sum(c.isdigit() for c in domain)
        
        return features
    
    def _extract_path_features(self, url: str) -> Dict[str, Any]:
        """Извлечь признаки пути и параметров"""
        features = {}
        
        parsed = urlparse(url)
        path = parsed.path
        query = parsed.query
        
        # Признаки пути
        features['num_dirs'] = path.count('/') - 1 if path else 0
        features['has_file_extension'] = 1 if '.' in path.split('/')[-1] else 0
        
        # HEX кодирование в URL
        features['hex_url'] = 1 if self.hex_pattern.search(url) else 0
        
        # Признаки параметров
        if query:
            params = parse_qs(query)
            
            # Проверка на наличие подозрительных параметров
            suspicious_params = ['redirect', 'return', 'url', 'next', 'data']
            features['has_suspicious_params'] = 1 if any(param in params for param in suspicious_params) else 0
            
            # Количество значений параметров
            total_values = sum(len(v) for v in params.values())
            features['avg_param_values'] = total_values / len(params) if params else 0
        
        return features
    
    def _extract_network_features(self, url: str) -> Dict[str, Any]:
        """Извлечь сетевые признаки"""
        features = {}
        
        parsed = urlparse(url)
        domain = parsed.netloc
        
        if not domain:
            return features
        
        try:
            # Попытка разрешения DNS
            ip = socket.gethostbyname(domain)
            features['dns_resolved'] = 1
            
            # Проверка на приватный IP
            try:
                ip_obj = ipaddress.ip_address(ip)
                features['is_private_ip'] = 1 if ip_obj.is_private else 0
            except:
                features['is_private_ip'] = 0
                
        except socket.gaierror:
            features['dns_resolved'] = 0
            features['is_private_ip'] = 0
        
        # Проверка на URL shortener
        features['is_shortener'] = 1 if self.shortener_pattern.search(url) else 0
        
        return features
    
    def _extract_security_features(self, url: str) -> Dict[str, Any]:
        """Извлечь признаки безопасности"""
        features = {}
        
        parsed = urlparse(url)
        domain = parsed.netloc
        
        if not domain:
            return features
        
        # Проверка SSL сертификата (упрощенная)
        features['has_ssl'] = 1 if parsed.scheme == 'https' else 0
        
        # Попытка получить WHOIS информацию
        try:
            whois_info = whois.whois(domain)
            
            # Возраст домена
            if whois_info.creation_date:
                if isinstance(whois_info.creation_date, list):
                    creation_date = whois_info.creation_date[0]
                else:
                    creation_date = whois_info.creation_date
                
                if creation_date:
                    age_days = (datetime.now() - creation_date).days
                    features['domain_age_days'] = age_days
                    features['is_new_domain'] = 1 if age_days < 30 else 0
        except:
            features['domain_age_days'] = 0
            features['is_new_domain'] = 1
        
        return features
    
    def _extract_semantic_features(self, url: str) -> Dict[str, Any]:
        """Извлечь семантические признаки"""
        features = {}
        
        url_lower = url.lower()
        
        # Проверка на подозрительные ключевые слова
        suspicious_count = sum(1 for keyword in self.suspicious_keywords if keyword in url_lower)
        features['suspicious_keywords'] = suspicious_count
        
        # Проверка на бренды (пример)
        brands = ['paypal', 'microsoft', 'google', 'apple', 'amazon', 'facebook']
        features['brand_in_url'] = 1 if any(brand in url_lower for brand in brands) else 0
        
        # Энтропия URL (простая мера)
        if url:
            entropy = self._calculate_entropy(url)
            features['url_entropy'] = entropy
        
        return features
    
    def _calculate_entropy(self, text: str) -> float:
        """Рассчитать энтропию строки"""
        if not text:
            return 0.0
        
        entropy = 0.0
        for char in set(text):
            p_x = text.count(char) / len(text)
            if p_x > 0:
                entropy += -p_x * (p_x and (p_x * p_x).log() / 2.0)
        
        return entropy
    
    def _get_minimal_features(self, url: str) -> Dict[str, Any]:
        """Получить минимальный набор признаков при ошибке"""
        return {
            'url_length': len(url) if url else 0,
            'has_https': 1 if url and url.startswith('https://') else 0,
            'has_http': 1 if url and url.startswith('http://') else 0,
            'error_occurred': 1
        }


# Функция для быстрого извлечения признаков
def extract_url_features(url: str) -> Dict[str, Any]:
    """Быстрое извлечение признаков из URL"""
    extractor = URLFeatureExtractor()
    return extractor.extract(url)