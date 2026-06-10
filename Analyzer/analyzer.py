"""
Модуль с классом для анализа и измнениня конфигураций маршрутизаторов
"""

import json
import logging
from collections import Counter
from datetime import datetime

logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/app.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)


class Config:
    """
    Класс для анализа и модификации конфигурации маршрутизатора
    Скрытые поля:
        _config: словарь с конфигурацией
        _original_snmp: исходное значение SNMP community
    """

    def __init__(self, config=None):
        """
        Инициализация анализатора
        Args:
            config: словарь с конфигурацией маршрутизатора
        """
        if config is None:
            self._config = {}
        else:
            self._config = config

        self._original_snmp = None

        logging.info(f"Создан экземпляр Config для {self._config.get('hostname', 'Unknown')}")
        logging.debug(f"  Конфигурация содержит интерфейсов: {len(self._config.get('interfaces', {}))}")



    @property
    def uptime_days(self):
        """
        Время работы маршрутизатора в днях
        Returns:
            float: количество дней (округление до 2 знаков)
        """
        uptime_seconds = self._config.get("uptime_seconds", 0)
        return round(uptime_seconds / 86400, 2)

    @property
    def hostname(self):
        """Имя маршрутизатора"""
        return self._config.get("hostname", "Unknown")

    @property
    def is_snmp_vulnerable(self):
        """Проверка на уязвимость SNMP (community = public)"""
        return self._config.get("snmp", {}).get("community") == "public"


    def get_load(self):
        """Текущая загрузка CPU и Memory"""
        return {
            'cpu_usage': self._config.get("cpu_usage", 0),
            'memory_usage': self._config.get("memory_usage", 0)
        }


    def interface_up(self, iface_name, new_ip):
        """
        Изменить статус интерфейса на up и назначить IP
        Args:
            iface_name: имя интерфейса
            new_ip: новый IP-адрес
        Returns:
            bool: True - если успешно, False - если интерфейс не найден
        """
        if iface_name in self._config.get("interfaces", {}):
            self._config["interfaces"][iface_name]["status"] = "up"
            self._config["interfaces"][iface_name]["ip"] = new_ip

            logging.info(f"{self.hostname}: интерфейс {iface_name} изменён: status=up, ip={new_ip}")
            return True
        else:
            logging.warning(f"{self.hostname}: интерфейс {iface_name} не найден")
            return False



    def add_interface(self, iface_name, ip, status="up"):
        """
        Добавить новый интерфейс
        Args:
            iface_name: имя нового интерфейса
            ip: IP-адрес
            status: статус
        """
        if "interfaces" not in self._config:
            self._config["interfaces"] = {}

        self._config["interfaces"][iface_name] = {
            "ip": ip,
            "status": status,
            "acl_in": None,
            "traffic_in_mb": 0,
            "traffic_out_mb": 0
        }
        logging.info(f"{self.hostname}: добавлен новый интерфейс {iface_name} с ip {ip}")
        return True


    def fix_snmp_public(self):
        """
        Заменить SNMP community 'public' на 'private'
        Returns:
            bool: True- если было изменено, False - если не требовалось изменение
        """
        if self._config.get("snmp", {}).get("community") == "public":
            self._original_snmp = self._config["snmp"]["community"]
            self._config["snmp"]["community"] = "private"
            logging.warning(f"{self.hostname}: SNMP public изменено на private")
            return True
        return False




    def get_traffic(self):
        """
        Подсчитать трафик по всем интерфейсам и определить самый нагруженный интерфес
        Returns:
            dict: статистика трафика
        """
        interfaces = self._config.get("interfaces", {})

        logging.debug(f"Начало подсчёта трафика для {self.hostname}, интерфейсов: {len(interfaces)}")


        total_in = 0 #сумма входящего трафика
        total_out = 0 #сумма исходящего трафика
        interf_name = None #имя интерфейса
        interf_total = -1 #значение трафика (-1 тк меньше 0 быть не может)

        for iface_name, iface_data in interfaces.items():
            traffic_in = iface_data.get("traffic_in_mb", 0)
            traffic_out = iface_data.get("traffic_out_mb", 0)
            total_in += traffic_in
            total_out += traffic_out

            iface_total = traffic_in + traffic_out
            if iface_total > interf_total:
                interf_total = iface_total
                interf_name = iface_name

        logging.debug(f"Завершён подсчёт трафика: total_in={total_in}, total_out={total_out}, busiest={interf_name}")

        return {
            'total_traffic_mb': total_in + total_out,
            'total_in_mb': total_in,
            'total_out_mb': total_out,
            'busiest_interface': interf_name,
            'busiest_traffic_mb': interf_total if interf_total > 0 else 0
        }




    def get_interface_status(self):
        """
        Подсчитать количество интерфейсов в статусе up и down
        Returns:
            dict: статистика статусов
        """
        interfaces = self._config.get("interfaces", {})

        logging.debug(f"Подсчёт статусов интерфейсов для {self.hostname}, всего: {len(interfaces)}")

        up_count = 0
        down_count = 0

        for iface in interfaces.values():
            if iface.get("status") == "up":
                up_count = up_count + 1
            else:
                down_count = down_count + 1

        total = len(interfaces)

        logging.debug(f"Результат: up={up_count}, down={down_count}")

        if total > 0:
            up_percent = (up_count / total) * 100
        else:
            up_percent = 0

        return {
            'up': up_count,
            'down': down_count,
            'up_percent': round(up_percent, 2)
        }





    def get_acl(self):
        """
        Подсчитать интерфейсы с настроенным ACL и статусом DENY_ALL
        Returns:
            dict: статистика ACL и DENY_ALL
        """
        interfaces = self._config.get("interfaces", {})

        logging.debug(f"Подсчёт ACL для {self.hostname}, интерфейсов: {len(interfaces)}")

        y_acl = 0
        no_acl = 0

        for iface_data in interfaces.values():
            acl = iface_data.get("acl_in")
            if acl is not None:
                y_acl += 1
                if acl == "DENY_ALL":
                    no_acl += 1

        logging.debug(f"Результат ACL: with_acl={y_acl}, with_deny_all={no_acl}")


        return {
            'with_acl': y_acl,
            'with_deny_all': no_acl
        }




    def get_static_routes(self):
        """
        Подсчитать сумму и среднюю метрику статических маршрутов
        Returns:
            dict: статистика метрик
        """
        static_routes = self._config.get("routing", {}).get("static", [])

        logging.debug(f"Подсчёт статических маршрутов для {self.hostname}, маршрутов: {len(static_routes)}")

        count = len(static_routes)

        if count == 0:
            return {'total_metric': 0, 'avg_metric': 0, 'count': 0}

        total_metric = 0

        for route in static_routes:
            metric_value = route.get("metric", 0)
            total_metric = total_metric + metric_value


        avg_metric = total_metric / count

        logging.debug(f"Результат: total_metric={total_metric}, avg_metric={avg_metric:.2f}")

        return {
            'total_metric': total_metric,
            'avg_metric': round(avg_metric, 2),
            'count': count
        }



    def total_routes(self):
        """
        Проверить соответствие total_routes сумме dynamic_routes и статических маршрутов
        Returns:
            dict: результат проверки
        """
        routing = self._config.get("routing", {})
        total_routes = routing.get("total_routes", 0)
        dynamic_routes = routing.get("dynamic_routes", 0)
        static_count = len(routing.get("static", []))

        calculated = dynamic_routes + static_count
        is_valid = (calculated == total_routes)

        if not is_valid:
            logging.warning(f"{self.hostname}: несоответствие маршрутов; total_routes={total_routes}, calculated={calculated}")

        return {
            'valid': is_valid,
            'total_routes': total_routes,
            'calculated': calculated
        }




    def get_blocked_ip(self):
        """
        Подсчитать заблокированные IP и вывести топ-3 подсети (два первых(левых) октета)
        Returns:
            dict: статистика блокировок
        """
        blocked_ips = self._config.get("security", {}).get("blocked_ips", [])
        total_blocked = len(blocked_ips)

        #подсети(первые 2 октета по заданию)
        subnets = []
        for ip in blocked_ips:
            parts = ip.split('.')
            if len(parts) >= 2:
                subnet = f"{parts[0]}.{parts[1]}"
                subnets.append(subnet)


        subnet_counts = Counter(subnets)

        sorted_subnets = sorted(subnet_counts.items(), key=lambda x: x[1], reverse=True)
        top_3 = sorted_subnets[:3]

        return {
            'total_blocked': total_blocked,
            'top_3_subnets': top_3
        }

    def get_average_load(self):
        """
        Рассчитать среднюю загрузку CPU и Memory для одного роутера
        Returns:
            float: среднее арифметическое CPU и Memory
        """
        cpu = self._config.get("cpu_usage", 0)
        memory = self._config.get("memory_usage", 0)
        return round((cpu + memory) / 2, 2)





    @staticmethod
    def read_configs_generator(filepath):
        """
        Генератор: читает конфигурации из JSON файла построчно(для этого файл сохранен в формате JSONLine)
        Args:
            filepath: путь к JSON Lines файлу
        Yield:
            dict: одна конфигурация маршрутизатора
        """
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line:
                    yield json.loads(line)




    def to_dict(self):
        """
        Сериализация состояния объекта в словарь
        Returns:
            dict: полное состояние объекта для сохранения в JSON
        """
        return {
            'config': self._config,
            'original_snmp': self._original_snmp,
            'timestamp': datetime.now().isoformat(),
            'class_name': self.__class__.__name__
        }

    @classmethod
    def from_dict(cls, data):
        """
        Десеализация объекта из словаря
        Args:
            data: словарь с состоянием объекта
        Returns:
            Config: восстановленный объект
        """
        analyzer = cls(data.get('config', {}))
        analyzer._original_snmp = data.get('original_snmp')
        return analyzer



    def save_state(self, filepath):
        """
        Сохранить полное состояние объекта в JSON файл
        Args:
            filepath: путь для сохранения
        """
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(self.to_dict(), f, ensure_ascii=False, indent=2)
        logging.info(f"Состояние объекта сохранено в {filepath}")



    @classmethod
    def load_state(cls, filepath):
        """
        Загрузить полное состояние объекта из JSON файла
        Args:
            filepath: путь к файлу с сохранённым состоянием
        Returns:
            Config: восстановленный объект
        """
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
        logging.info(f"Состояние объекта загружено из {filepath}")
        return cls.from_dict(data)




    def generate_full_analysis_report(self):
        """
        Сгенерировать полный аналитический отчёт по всем задачам
        Returns:
            dict: отчёт в формате JSON
        """
        report = {
            "report_metadata": {
                "hostname": self.hostname,
                "generated_at": datetime.now().isoformat(),
                "analyzer_class": self.__class__.__name__
            },

            "task1_set_interface_up": {
                "description": "Изменить статус GigabitEthernet0/1 на up и назначить IP 10.0.0.2",
                "result": self.interface_up("GigabitEthernet0/1", "10.0.0.2")
            },

            "task2_add_interface": {
                "description": "Добавить интерфейс GigabitEthernet0/2 с IP 192.168.2.1 и статусом up",
                "result": self.add_interface("GigabitEthernet0/2", "192.168.2.1", "up")
            },

            "task3_snmp_security": {
                "description": "Проверка и исправление SNMP public",
                "was_vulnerable": self.is_snmp_vulnerable,
                "fixed": self.fix_snmp_public(),
                "current_community": self._config.get("snmp", {}).get("community")
            },

            "task4_traffic_stats": self.get_traffic(),

            "task5_interface_status": self.get_interface_status(),

            "task6_acl_stats": self.get_acl(),

            "task7_static_routes_metric": self.get_static_routes(),

            "task8_total_routes_validation": self.total_routes(),

            "task9_blocked_ips_stats": self.get_blocked_ip(),

            "task10_system_stats": {
                "uptime_days": self.uptime_days,
                "cpu_usage_percent": self.get_load()["cpu_usage"],
                "memory_usage_percent": self.get_load()["memory_usage"]
            }
        }

        return report

    def save_report(self, filepath):
        """
        Сохранить аналитический отчёт в JSON файл
        Args:
            filepath: путь для сохранения отчёта
        """
        report = self.generate_full_analysis_report()
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        logging.info(f"Аналитический отчёт сохранён в {filepath}")
        return report




#демо часть
if __name__ == "__main__":
    demo_config = {
        "hostname": "Router1",
        "interfaces": {
            "GigabitEthernet0/0": {
                "ip": "192.168.1.1",
                "status": "up",
                "acl_in": "ALLOW_HTTP",
                "traffic_in_mb": 1250,
                "traffic_out_mb": 890
            },
            "GigabitEthernet0/1": {
                "ip": "10.0.0.1",
                "status": "down",
                "acl_in": None,
                "traffic_in_mb": 0,
                "traffic_out_mb": 0
            },
            "FastEthernet0/0": {
                "ip": "172.16.1.1",
                "status": "up",
                "acl_in": "ALLOW_SSH",
                "traffic_in_mb": 3400,
                "traffic_out_mb": 2100
            },
            "FastEthernet0/1": {
                "ip": "172.16.2.1",
                "status": "up",
                "acl_in": "DENY_ALL",
                "traffic_in_mb": 0,
                "traffic_out_mb": 500
            }
        },
        "routing": {
            "static": [
                {"destination": "0.0.0.0/0", "next_hop": "10.0.0.254", "metric": 1},
                {"destination": "192.168.10.0/24", "next_hop": "172.16.1.254", "metric": 2}
            ],
            "dynamic_routes": 142,
            "total_routes": 144
        },
        "snmp": {"community": "public", "access": "read-only"},
        "security": {
            "failed_logins": 23,
            "last_attack_timestamp": "2025-06-03T08:15:00",
            "blocked_ips": ["192.168.1.100", "10.0.0.50", "172.16.3.200", "192.168.1.105"]
        },
        "uptime_seconds": 864000,
        "cpu_usage": 45.5,
        "memory_usage": 62.3
    }

    analyzer = Config(demo_config)

    # analyzer.interface_up("GigabitEthernet0/1", "10.0.0.2")
    # analyzer.add_interface("GigabitEthernet0/2", "192.168.2.1", "up")
    # analyzer.fix_snmp_public()
    # analyzer.get_traffic()
    # analyzer.get_interface_status()
    # analyzer.get_acl()
    # analyzer.get_static_routes()
    # analyzer.total_routes()
    # analyzer.get_blocked_ip()
    # analyzer.uptime_days
    # analyzer.get_load()

    analyzer.save_report("../data/analysis_report.json")
    analyzer.save_state("../data/analyzer_state.json")
