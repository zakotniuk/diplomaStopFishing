"""Скрипт для тестирования API системы обнаружения фишинга"""

import requests
import json
import time
import argparse
from typing import Dict, List
import sys


def test_health(endpoint: str) -> bool:
    """Тест проверки здоровья"""
    try:
        response = requests.get(f"{endpoint}/api/v1/health", timeout=5)
        if response.status_code == 200:
            data = response.json()
            print(f"✅ Health check: {data.get('status', 'unknown')}")
            print(f"   Model: {data.get('model', {}).get('loaded', False)}")
            return True
        else:
            print(f"❌ Health check failed: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Health check error: {e}")
        return False


def test_url_scan(endpoint: str, url: str) -> Dict:
    """Тест сканирования URL"""
    try:
        payload = {"url": url}
        start_time = time.time()
        
        response = requests.post(
            f"{endpoint}/api/v1/scan/url",
            json=payload,
            timeout=10
        )
        
        latency = (time.time() - start_time) * 1000  # в мс
        
        if response.status_code == 200:
            data = response.json()
            print(f"✅ URL scan successful ({latency:.1f}ms)")
            print(f"   URL: {url[:50]}...")
            print(f"   Result: {'PHISHING' if data.get('is_phishing') else 'LEGITIMATE'}")
            print(f"   Probability: {data.get('probability', 0):.3f}")
            print(f"   Confidence: {data.get('confidence', 0):.2f}")
            
            if data.get('explanations'):
                print(f"   Explanations: {len(data['explanations'])} features")
                for exp in data['explanations'][:3]:  # Показываем первые 3
                    print(f"     - {exp.get('feature')}: {exp.get('impact', '')}")
            
            return {"success": True, "latency": latency, "data": data}
        else:
            print(f"❌ URL scan failed: {response.status_code}")
            print(f"   Response: {response.text[:200]}")
            return {"success": False, "error": response.text}
            
    except Exception as e:
        print(f"❌ URL scan error: {e}")
        return {"success": False, "error": str(e)}


def test_email_scan(endpoint: str, email_content: str) -> Dict:
    """Тест сканирования email"""
    try:
        payload = {
            "email_content": email_content,
            "subject": "Important: Verify your account",
            "sender": "security@example.com"
        }
        
        response = requests.post(
            f"{endpoint}/api/v1/scan/email",
            json=payload,
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            print(f"✅ Email scan successful")
            print(f"   Result: {'PHISHING' if data.get('is_phishing') else 'LEGITIMATE'}")
            return {"success": True, "data": data}
        else:
            print(f"❌ Email scan failed: {response.status_code}")
            return {"success": False, "error": response.text}
            
    except Exception as e:
        print(f"❌ Email scan error: {e}")
        return {"success": False, "error": str(e)}


def test_metrics(endpoint: str) -> bool:
    """Тест получения метрик"""
    try:
        response = requests.get(f"{endpoint}/api/v1/metrics", timeout=5)
        if response.status_code == 200:
            # Проверяем, что это метрики Prometheus
            if "http_requests_total" in response.text:
                print(f"✅ Metrics endpoint working")
                return True
            else:
                print(f"⚠️  Metrics format unexpected")
                return False
        else:
            print(f"❌ Metrics failed: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Metrics error: {e}")
        return False


def test_rate_limiting(endpoint: str) -> bool:
    """Тест rate limiting"""
    print("Testing rate limiting (sending 5 rapid requests)...")
    
    successes = 0
    failures = 0
    
    for i in range(5):
        try:
            response = requests.post(
                f"{endpoint}/api/v1/scan/url",
                json={"url": f"https://test{i}.com"},
                timeout=2
            )
            
            if response.status_code == 200:
                successes += 1
            elif response.status_code == 429:
                failures += 1
                if failures == 1:
                    print(f"✅ Rate limiting detected (request {i+1})")
            
            time.sleep(0.1)  # Небольшая задержка
            
        except Exception:
            pass
    
    if failures > 0:
        print(f"   Rate limiting working: {failures} requests limited")
        return True
    else:
        print(f"⚠️  No rate limiting detected")
        return False


def run_performance_test(endpoint: str, num_requests: int = 10) -> Dict:
    """Запуск теста производительности"""
    print(f"\nRunning performance test ({num_requests} requests)...")
    
    test_urls = [
        "https://example.com",
        "https://google.com",
        "https://github.com",
        "http://phishing-test.tk/login",
        "http://secure-verify-account.ga/update"
    ]
    
    latencies = []
    successes = 0
    
    for i in range(num_requests):
        url = test_urls[i % len(test_urls)]
        
        try:
            result = test_url_scan(endpoint, url)
            if result["success"]:
                successes += 1
                latencies.append(result["latency"])
            
            # Небольшая задержка между запросами
            if i < num_requests - 1:
                time.sleep(0.5)
                
        except Exception as e:
            print(f"Request {i+1} failed: {e}")
    
    if latencies:
        avg_latency = sum(latencies) / len(latencies)
        min_latency = min(latencies)
        max_latency = max(latencies)
        
        print(f"\n📊 Performance Results:")
        print(f"   Success rate: {successes}/{num_requests} ({successes/num_requests*100:.1f}%)")
        print(f"   Avg latency: {avg_latency:.1f}ms")
        print(f"   Min latency: {min_latency:.1f}ms")
        print(f"   Max latency: {max_latency:.1f}ms")
        
        # Проверяем требования к производительности
        if avg_latency < 100:
            print(f"   ✅ Meets latency requirement (<100ms)")
        else:
            print(f"   ⚠️  Does not meet latency requirement")
        
        return {
            "success_rate": successes/num_requests,
            "avg_latency": avg_latency,
            "min_latency": min_latency,
            "max_latency": max_latency
        }
    
    return {}


def main():
    parser = argparse.ArgumentParser(description='Тестирование API системы обнаружения фишинга')
    parser.add_argument('--endpoint', type=str, default='http://localhost:5000',
                       help='Базовый URL API')
    parser.add_argument('--url', type=str, 
                       default='https://example.com',
                       help='URL для тестирования')
    parser.add_argument('--performance', action='store_true',
                       help='Запуск теста производительности')
    parser.add_argument('--requests', type=int, default=10,
                       help='Количество запросов для теста производительности')
    parser.add_argument('--all', action='store_true',
                       help='Запуск всех тестов')
    
    args = parser.parse_args()
    
    print(f"Testing API at {args.endpoint}")
    print("=" * 50)
    
    results = {
        "health": False,
        "url_scan": False,
        "email_scan": False,
        "metrics": False,
        "rate_limiting": False
    }
    
    # Тест здоровья
    print("\n1. Health Check:")
    results["health"] = test_health(args.endpoint)
    
    # Тест сканирования URL
    print("\n2. URL Scan:")
    url_result = test_url_scan(args.endpoint, args.url)
    results["url_scan"] = url_result.get("success", False)
    
    # Тест сканирования email
    print("\n3. Email Scan:")
    email_content = "Dear user, please verify your account by clicking the link..."
    email_result = test_email_scan(args.endpoint, email_content)
    results["email_scan"] = email_result.get("success", False)
    
    # Тест метрик
    print("\n4. Metrics:")
    results["metrics"] = test_metrics(args.endpoint)
    
    # Тест rate limiting
    print("\n5. Rate Limiting:")
    results["rate_limiting"] = test_rate_limiting(args.endpoint)
    
    # Тест производительности
    if args.performance or args.all:
        perf_results = run_performance_test(args.endpoint, args.requests)
        results["performance"] = perf_results
    
    # Сводка
    print("\n" + "=" * 50)
    print("TEST SUMMARY:")
    print("=" * 50)
    
    passed = sum(1 for v in results.values() if v is True)
    total = sum(1 for v in results.values() if isinstance(v, bool))
    
    for test_name, result in results.items():
        if isinstance(result, bool):
            status = "✅ PASS" if result else "❌ FAIL"
            print(f"{test_name:20} {status}")
    
    print(f"\nTotal: {passed}/{total} tests passed")
    
    if passed == total:
        print("\n🎉 All tests passed!")
        sys.exit(0)
    else:
        print("\n⚠️  Some tests failed")
        sys.exit(1)


if __name__ == '__main__':
    main()