#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <map>
#include <thread>
#include <mutex>
#include <chrono>
#include <cstring>
#include <cstdlib>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>

std::string author = "t.me/Bengamin_Button t.me/XillenAdapter";

class VPNClient {
private:
    std::string serverIP;
    int serverPort;
    std::string username;
    std::string password;
    std::string configFile;
    bool connected;
    int clientSocket;
    SSL_CTX* sslContext;
    SSL* sslConnection;
    std::mutex connectionMutex;
    std::vector<std::string> servers;
    std::map<std::string, std::string> serverConfigs;
    
public:
    VPNClient() : serverPort(443), connected(false), clientSocket(-1), 
                  sslContext(nullptr), sslConnection(nullptr) {
        configFile = "vpn_config.json";
        loadConfiguration();
        initializeSSL();
    }
    
    ~VPNClient() {
        disconnect();
        cleanupSSL();
    }
    
    void initializeSSL() {
        SSL_library_init();
        SSL_load_error_strings();
        OpenSSL_add_all_algorithms();
        
        sslContext = SSL_CTX_new(TLS_client_method());
        if (!sslContext) {
            std::cerr << "Ошибка создания SSL контекста" << std::endl;
            return;
        }
        
        SSL_CTX_set_verify(sslContext, SSL_VERIFY_NONE, nullptr);
        SSL_CTX_set_options(sslContext, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3);
    }
    
    void cleanupSSL() {
        if (sslConnection) {
            SSL_free(sslConnection);
            sslConnection = nullptr;
        }
        if (sslContext) {
            SSL_CTX_free(sslContext);
            sslContext = nullptr;
        }
        EVP_cleanup();
        ERR_free_strings();
    }
    
    void loadConfiguration() {
        std::ifstream config(configFile);
        if (!config.is_open()) {
            createDefaultConfig();
            return;
        }
        
        std::string line;
        while (std::getline(config, line)) {
            size_t pos = line.find('=');
            if (pos != std::string::npos) {
                std::string key = line.substr(0, pos);
                std::string value = line.substr(pos + 1);
                
                if (key == "server") serverIP = value;
                else if (key == "port") serverPort = std::stoi(value);
                else if (key == "username") username = value;
                else if (key == "password") password = value;
            }
        }
        config.close();
        
        loadServerList();
    }
    
    void createDefaultConfig() {
        std::ofstream config(configFile);
        config << "server=127.0.0.1\n";
        config << "port=443\n";
        config << "username=user\n";
        config << "password=pass\n";
        config.close();
        
        std::cout << "Создан файл конфигурации: " << configFile << std::endl;
    }
    
    void loadServerList() {
        servers = {
            "us1.xillenvpn.com:443",
            "us2.xillenvpn.com:443", 
            "eu1.xillenvpn.com:443",
            "eu2.xillenvpn.com:443",
            "asia1.xillenvpn.com:443",
            "asia2.xillenvpn.com:443"
        };
        
        for (const auto& server : servers) {
            size_t pos = server.find(':');
            std::string ip = server.substr(0, pos);
            std::string port = server.substr(pos + 1);
            serverConfigs[ip] = port;
        }
    }
    
    bool connectToServer(const std::string& server = "") {
        std::lock_guard<std::mutex> lock(connectionMutex);
        
        if (connected) {
            std::cout << "Уже подключен к серверу" << std::endl;
            return true;
        }
        
        std::string targetServer = server.empty() ? serverIP : server;
        int targetPort = serverPort;
        
        if (!server.empty() && serverConfigs.find(server) != serverConfigs.end()) {
            targetPort = std::stoi(serverConfigs[server]);
        }
        
        std::cout << "Подключение к " << targetServer << ":" << targetPort << std::endl;
        
        clientSocket = socket(AF_INET, SOCK_STREAM, 0);
        if (clientSocket < 0) {
            std::cerr << "Ошибка создания сокета" << std::endl;
            return false;
        }
        
        struct sockaddr_in serverAddr;
        serverAddr.sin_family = AF_INET;
        serverAddr.sin_port = htons(targetPort);
        
        if (inet_pton(AF_INET, targetServer.c_str(), &serverAddr.sin_addr) <= 0) {
            std::cerr << "Неверный IP адрес сервера" << std::endl;
            close(clientSocket);
            return false;
        }
        
        if (connect(clientSocket, (struct sockaddr*)&serverAddr, sizeof(serverAddr)) < 0) {
            std::cerr << "Ошибка подключения к серверу" << std::endl;
            close(clientSocket);
            return false;
        }
        
        sslConnection = SSL_new(sslContext);
        if (!sslConnection) {
            std::cerr << "Ошибка создания SSL соединения" << std::endl;
            close(clientSocket);
            return false;
        }
        
        SSL_set_fd(sslConnection, clientSocket);
        
        if (SSL_connect(sslConnection) <= 0) {
            std::cerr << "Ошибка SSL handshake" << std::endl;
            SSL_free(sslConnection);
            close(clientSocket);
            return false;
        }
        
        if (authenticate()) {
            connected = true;
            std::cout << "✅ Успешно подключен к VPN серверу" << std::endl;
            startTunnel();
            return true;
        } else {
            std::cerr << "❌ Ошибка аутентификации" << std::endl;
            SSL_free(sslConnection);
            close(clientSocket);
            return false;
        }
    }
    
    bool authenticate() {
        std::string authMessage = "AUTH:" + username + ":" + password;
        
        if (SSL_write(sslConnection, authMessage.c_str(), authMessage.length()) <= 0) {
            return false;
        }
        
        char response[256];
        int bytes = SSL_read(sslConnection, response, sizeof(response) - 1);
        if (bytes <= 0) {
            return false;
        }
        
        response[bytes] = '\0';
        return strcmp(response, "AUTH_OK") == 0;
    }
    
    void startTunnel() {
        std::thread tunnelThread(&VPNClient::tunnelTraffic, this);
        tunnelThread.detach();
    }
    
    void tunnelTraffic() {
        std::cout << "🚇 Туннель трафика запущен" << std::endl;
        
        while (connected) {
            char buffer[4096];
            int bytes = SSL_read(sslConnection, buffer, sizeof(buffer));
            
            if (bytes <= 0) {
                std::cout << "Соединение с сервером потеряно" << std::endl;
                break;
            }
            
            processIncomingData(buffer, bytes);
            
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        
        disconnect();
    }
    
    void processIncomingData(const char* data, int length) {
        std::string message(data, length);
        
        if (message.find("PING") == 0) {
            sendKeepAlive();
        } else if (message.find("ROUTE:") == 0) {
            updateRouting(message.substr(6));
        } else if (message.find("DNS:") == 0) {
            updateDNS(message.substr(4));
        }
    }
    
    void sendKeepAlive() {
        std::string keepAlive = "PONG";
        SSL_write(sslConnection, keepAlive.c_str(), keepAlive.length());
    }
    
    void updateRouting(const std::string& routes) {
        std::cout << "🛣️  Обновление маршрутизации: " << routes << std::endl;
    }
    
    void updateDNS(const std::string& dnsServers) {
        std::cout << "🌐 Обновление DNS серверов: " << dnsServers << std::endl;
    }
    
    void disconnect() {
        std::lock_guard<std::mutex> lock(connectionMutex);
        
        if (!connected) {
            return;
        }
        
        connected = false;
        
        if (sslConnection) {
            SSL_shutdown(sslConnection);
            SSL_free(sslConnection);
            sslConnection = nullptr;
        }
        
        if (clientSocket >= 0) {
            close(clientSocket);
            clientSocket = -1;
        }
        
        std::cout << "🔌 Отключен от VPN сервера" << std::endl;
    }
    
    void showStatus() {
        std::cout << "\n=== СТАТУС VPN КЛИЕНТА ===" << std::endl;
        std::cout << "Автор: " << author << std::endl;
        std::cout << "Статус: " << (connected ? "Подключен" : "Отключен") << std::endl;
        if (connected) {
            std::cout << "Сервер: " << serverIP << ":" << serverPort << std::endl;
            std::cout << "Пользователь: " << username << std::endl;
        }
        std::cout << "SSL: " << (sslConnection ? "Активен" : "Неактивен") << std::endl;
    }
    
    void showServerList() {
        std::cout << "\n=== ДОСТУПНЫЕ СЕРВЕРЫ ===" << std::endl;
        for (size_t i = 0; i < servers.size(); ++i) {
            std::cout << (i + 1) << ". " << servers[i] << std::endl;
        }
    }
    
    void changeServer() {
        showServerList();
        std::cout << "Выберите сервер (1-" << servers.size() << "): ";
        
        int choice;
        std::cin >> choice;
        
        if (choice >= 1 && choice <= static_cast<int>(servers.size())) {
            disconnect();
            std::string selectedServer = servers[choice - 1];
            size_t pos = selectedServer.find(':');
            std::string ip = selectedServer.substr(0, pos);
            connectToServer(ip);
        } else {
            std::cout << "Неверный выбор сервера" << std::endl;
        }
    }
    
    void showMenu() {
        std::cout << "\n=== XILLEN VPN CLIENT ===" << std::endl;
        std::cout << "1. Подключиться" << std::endl;
        std::cout << "2. Отключиться" << std::endl;
        std::cout << "3. Статус" << std::endl;
        std::cout << "4. Список серверов" << std::endl;
        std::cout << "5. Сменить сервер" << std::endl;
        std::cout << "6. Настройки" << std::endl;
        std::cout << "7. Тест скорости" << std::endl;
        std::cout << "0. Выход" << std::endl;
    }
    
    void showSettings() {
        std::cout << "\n=== НАСТРОЙКИ ===" << std::endl;
        std::cout << "Текущий сервер: " << serverIP << ":" << serverPort << std::endl;
        std::cout << "Пользователь: " << username << std::endl;
        std::cout << "Файл конфигурации: " << configFile << std::endl;
        
        std::cout << "\nИзменить настройки? (y/n): ";
        char choice;
        std::cin >> choice;
        
        if (choice == 'y' || choice == 'Y') {
            std::cout << "Новый сервер: ";
            std::cin >> serverIP;
            std::cout << "Новый порт: ";
            std::cin >> serverPort;
            std::cout << "Новый пользователь: ";
            std::cin >> username;
            std::cout << "Новый пароль: ";
            std::cin >> password;
            
            saveConfiguration();
            std::cout << "Настройки сохранены" << std::endl;
        }
    }
    
    void saveConfiguration() {
        std::ofstream config(configFile);
        config << "server=" << serverIP << "\n";
        config << "port=" << serverPort << "\n";
        config << "username=" << username << "\n";
        config << "password=" << password << "\n";
        config.close();
    }
    
    void speedTest() {
        if (!connected) {
            std::cout << "Сначала подключитесь к VPN серверу" << std::endl;
            return;
        }
        
        std::cout << "🏃 Тест скорости..." << std::endl;
        
        auto start = std::chrono::high_resolution_clock::now();
        
        std::string testData(1024 * 1024, 'A');
        int bytesSent = SSL_write(sslConnection, testData.c_str(), testData.length());
        
        auto end = std::chrono::high_resolution_clock::now();
        auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
        
        if (bytesSent > 0) {
            double speed = (bytesSent * 8.0) / (duration.count() / 1000.0) / 1000000.0;
            std::cout << "📊 Скорость: " << speed << " Мбит/с" << std::endl;
        } else {
            std::cout << "❌ Ошибка теста скорости" << std::endl;
        }
    }
    
    void run() {
        std::cout << author << std::endl;
        std::cout << "🔐 Xillen VPN Client запущен" << std::endl;
        
        int choice;
        while (true) {
            showMenu();
            std::cout << "Выберите опцию: ";
            std::cin >> choice;
            
            switch (choice) {
                case 1:
                    connectToServer();
                    break;
                case 2:
                    disconnect();
                    break;
                case 3:
                    showStatus();
                    break;
                case 4:
                    showServerList();
                    break;
                case 5:
                    changeServer();
                    break;
                case 6:
                    showSettings();
                    break;
                case 7:
                    speedTest();
                    break;
                case 0:
                    disconnect();
                    std::cout << "👋 До свидания!" << std::endl;
                    return;
                default:
                    std::cout << "Неверный выбор!" << std::endl;
            }
        }
    }
};

void signalHandler(int signal) {
    std::cout << "\nПолучен сигнал " << signal << ", завершение работы..." << std::endl;
    exit(0);
}

int main() {
    signal(SIGINT, signalHandler);
    signal(SIGTERM, signalHandler);
    
    VPNClient client;
    client.run();
    
    return 0;
}