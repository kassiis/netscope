package services

// ServiceInfo holds service identification data.
type ServiceInfo struct {
	Port            int    `json:"port"`
	InferredService string `json:"inferred_service"`
	Description     string `json:"description"`
	Protocol        string `json:"protocol"`
}

// ServiceCatalog maps well-known TCP ports to known service info.
var ServiceCatalog = map[int]ServiceInfo{
	7:     {Port: 7, InferredService: "echo", Description: "Echo Protocol", Protocol: "TCP"},
	20:    {Port: 20, InferredService: "ftp-data", Description: "FTP Data Transfer", Protocol: "TCP"},
	21:    {Port: 21, InferredService: "ftp", Description: "File Transfer Protocol", Protocol: "TCP"},
	22:    {Port: 22, InferredService: "ssh", Description: "Secure Shell", Protocol: "TCP"},
	23:    {Port: 23, InferredService: "telnet", Description: "Telnet Unencrypted Text", Protocol: "TCP"},
	25:    {Port: 25, InferredService: "smtp", Description: "Simple Mail Transfer Protocol", Protocol: "TCP"},
	53:    {Port: 53, InferredService: "dns", Description: "Domain Name System", Protocol: "TCP"},
	80:    {Port: 80, InferredService: "http", Description: "Hypertext Transfer Protocol", Protocol: "TCP"},
	88:    {Port: 88, InferredService: "kerberos", Description: "Kerberos Authentication", Protocol: "TCP"},
	110:   {Port: 110, InferredService: "pop3", Description: "Post Office Protocol v3", Protocol: "TCP"},
	111:   {Port: 111, InferredService: "rpcbind", Description: "SUN Remote Procedure Call", Protocol: "TCP"},
	135:   {Port: 135, InferredService: "msrpc", Description: "Microsoft RPC Endpoint Mapper", Protocol: "TCP"},
	139:   {Port: 139, InferredService: "netbios-ssn", Description: "NetBIOS Session Service", Protocol: "TCP"},
	143:   {Port: 143, InferredService: "imap", Description: "Internet Message Access Protocol", Protocol: "TCP"},
	389:   {Port: 389, InferredService: "ldap", Description: "Lightweight Directory Access Protocol", Protocol: "TCP"},
	443:   {Port: 443, InferredService: "https", Description: "HTTP over TLS/SSL", Protocol: "TCP"},
	445:   {Port: 445, InferredService: "microsoft-ds", Description: "Microsoft SMB Domain Services", Protocol: "TCP"},
	465:   {Port: 465, InferredService: "smtps", Description: "SMTP over TLS/SSL", Protocol: "TCP"},
	587:   {Port: 587, InferredService: "submission", Description: "Message Submission (SMTP)", Protocol: "TCP"},
	636:   {Port: 636, InferredService: "ldaps", Description: "LDAP over TLS/SSL", Protocol: "TCP"},
	993:   {Port: 993, InferredService: "imaps", Description: "IMAP over TLS/SSL", Protocol: "TCP"},
	995:   {Port: 995, InferredService: "pop3s", Description: "POP3 over TLS/SSL", Protocol: "TCP"},
	1080:  {Port: 1080, InferredService: "socks", Description: "SOCKS Proxy", Protocol: "TCP"},
	1433:  {Port: 1433, InferredService: "mssql", Description: "Microsoft SQL Server", Protocol: "TCP"},
	1521:  {Port: 1521, InferredService: "oracle", Description: "Oracle Database Listener", Protocol: "TCP"},
	2049:  {Port: 2049, InferredService: "nfs", Description: "Network File System", Protocol: "TCP"},
	2375:  {Port: 2375, InferredService: "docker", Description: "Docker REST API (Plain)", Protocol: "TCP"},
	2376:  {Port: 2376, InferredService: "docker-tls", Description: "Docker REST API (TLS)", Protocol: "TCP"},
	3306:  {Port: 3306, InferredService: "mysql", Description: "MySQL / MariaDB Database", Protocol: "TCP"},
	3389:  {Port: 3389, InferredService: "rdp", Description: "Remote Desktop Protocol", Protocol: "TCP"},
	5432:  {Port: 5432, InferredService: "postgresql", Description: "PostgreSQL Database Server", Protocol: "TCP"},
	5672:  {Port: 5672, InferredService: "amqp", Description: "RabbitMQ AMQP", Protocol: "TCP"},
	5900:  {Port: 5900, InferredService: "vnc", Description: "VNC Remote Display", Protocol: "TCP"},
	6379:  {Port: 6379, InferredService: "redis", Description: "Redis In-Memory Key-Value Store", Protocol: "TCP"},
	8000:  {Port: 8000, InferredService: "http-alt", Description: "Common HTTP Alternative Port", Protocol: "TCP"},
	8080:  {Port: 8080, InferredService: "http-proxy", Description: "HTTP Proxy / Alternate Web Server", Protocol: "TCP"},
	8443:  {Port: 8443, InferredService: "https-alt", Description: "HTTPS Alternative Port", Protocol: "TCP"},
	8888:  {Port: 8888, InferredService: "http-alt", Description: "Alternative HTTP Port", Protocol: "TCP"},
	9000:  {Port: 9000, InferredService: "sonar-minio", Description: "SonarQube / PHP-FPM / MinIO", Protocol: "TCP"},
	9092:  {Port: 9092, InferredService: "kafka", Description: "Apache Kafka Broker", Protocol: "TCP"},
	9200:  {Port: 9200, InferredService: "elasticsearch", Description: "Elasticsearch REST API", Protocol: "TCP"},
	11211: {Port: 11211, InferredService: "memcached", Description: "Memcached Caching System", Protocol: "TCP"},
	27017: {Port: 27017, InferredService: "mongodb", Description: "MongoDB NoSQL Database", Protocol: "TCP"},
}

// Lookup returns inferred service info for the given port.
func Lookup(port int) ServiceInfo {
	if info, ok := ServiceCatalog[port]; ok {
		return info
	}
	return ServiceInfo{
		Port:            port,
		InferredService: "unknown",
		Description:     "Unassigned / Custom Service",
		Protocol:        "TCP",
	}
}
