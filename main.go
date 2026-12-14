/*
 * ClickHouse to Prometheus Exporter
 * Copyright (C) 2025
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 */

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"gopkg.in/yaml.v3"
)

// Config represents the application configuration
type Config struct {
	ClickHouseURL    string        `json:"clickhouse_url" yaml:"clickhouse_url"`
	PrometheusPort   int           `json:"prometheus_port" yaml:"prometheus_port"`
	QueryInterval    time.Duration `json:"query_interval" yaml:"query_interval"`
	Queries          []QueryConfig `json:"queries" yaml:"queries"`
	Debug            bool          `json:"debug" yaml:"debug"`
	ClickHouseConfig ClickHouseConfig `json:"clickhouse_config" yaml:"clickhouse_config"`
}

// ClickHouseConfig holds ClickHouse connection settings
type ClickHouseConfig struct {
	Username     string `json:"username" yaml:"username"`
	Password     string `json:"password" yaml:"password"`
	Database     string `json:"database" yaml:"database"`
	MaxOpenConns int    `json:"max_open_conns" yaml:"max_open_conns"`
	MaxIdleConns int    `json:"max_idle_conns" yaml:"max_idle_conns"`
	// Secure enables TLS (with certificate verification) on the native protocol.
	// Without it the password is sent in cleartext in the client Hello packet.
	Secure bool   `json:"secure" yaml:"secure"`
	CAFile string `json:"ca_file" yaml:"ca_file"` // optional CA bundle for Secure
}

// QueryConfig represents a single query configuration
type QueryConfig struct {
	Name        string            `json:"name" yaml:"name"`
	Query       string            `json:"query" yaml:"query"`
	MetricName  string            `json:"metric_name" yaml:"metric_name"`
	MetricType  string            `json:"metric_type" yaml:"metric_type"` // gauge, counter
	Help        string            `json:"help" yaml:"help"`
	Labels      []string          `json:"labels" yaml:"labels"`
	ValueColumn string            `json:"value_column" yaml:"value_column"`
	LabelColumns map[string]string `json:"label_columns" yaml:"label_columns"` // column_name -> label_name
}

// Exporter holds the state of our exporter
type Exporter struct {
	db      *sql.DB
	config  *Config
	metrics map[string]prometheus.Collector
	mutex   sync.RWMutex
}

// NewExporter creates a new exporter instance
func NewExporter(config *Config) (*Exporter, error) {
	// Build ClickHouse connection string
	opts := &clickhouse.Options{
		Addr: []string{config.ClickHouseURL},
		Auth: clickhouse.Auth{
			Database: config.ClickHouseConfig.Database,
			Username: config.ClickHouseConfig.Username,
			Password: config.ClickHouseConfig.Password,
		},
	}
	if config.ClickHouseConfig.Secure {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
		if config.ClickHouseConfig.CAFile != "" {
			pem, err := os.ReadFile(config.ClickHouseConfig.CAFile)
			if err != nil {
				return nil, fmt.Errorf("failed to read ca_file: %w", err)
			}
			tlsConfig.RootCAs = x509.NewCertPool()
			if !tlsConfig.RootCAs.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("no certificates found in ca_file %s", config.ClickHouseConfig.CAFile)
			}
		}
		opts.TLS = tlsConfig
	}
	conn := clickhouse.OpenDB(opts)

	// Configure connection pool
	if config.ClickHouseConfig.MaxOpenConns > 0 {
		conn.SetMaxOpenConns(config.ClickHouseConfig.MaxOpenConns)
	}
	if config.ClickHouseConfig.MaxIdleConns > 0 {
		conn.SetMaxIdleConns(config.ClickHouseConfig.MaxIdleConns)
	}

	// Test connection
	if err := conn.Ping(); err != nil {
		return nil, fmt.Errorf("failed to ping ClickHouse: %w", err)
	}

	exporter := &Exporter{
		db:      conn,
		config:  config,
		metrics: make(map[string]prometheus.Collector),
	}

	// Initialize metrics
	if err := exporter.initializeMetrics(); err != nil {
		return nil, fmt.Errorf("failed to initialize metrics: %w", err)
	}

	return exporter, nil
}

// initializeMetrics creates Prometheus metrics for each query
func (e *Exporter) initializeMetrics() error {
	for _, queryConfig := range e.config.Queries {
		var metric prometheus.Collector

		opts := prometheus.Opts{
			Name: queryConfig.MetricName,
			Help: queryConfig.Help,
		}

		labelNames := make([]string, 0, len(queryConfig.LabelColumns))
		for _, labelName := range queryConfig.LabelColumns {
			labelNames = append(labelNames, labelName)
		}

		switch strings.ToLower(queryConfig.MetricType) {
		case "gauge":
			if len(labelNames) > 0 {
				metric = prometheus.NewGaugeVec(prometheus.GaugeOpts(opts), labelNames)
			} else {
				metric = prometheus.NewGauge(prometheus.GaugeOpts(opts))
			}
		case "counter":
			if len(labelNames) > 0 {
				metric = prometheus.NewCounterVec(prometheus.CounterOpts(opts), labelNames)
			} else {
				metric = prometheus.NewCounter(prometheus.CounterOpts(opts))
			}
		default:
			return fmt.Errorf("unsupported metric type: %s", queryConfig.MetricType)
		}

		e.metrics[queryConfig.Name] = metric
		prometheus.MustRegister(metric)
	}

	return nil
}

// executeQuery runs a single query and updates the corresponding metric
func (e *Exporter) executeQuery(ctx context.Context, queryConfig QueryConfig) error {
	start := time.Now()
	
	if e.config.Debug {
		log.Printf("[DEBUG] Executing query '%s': %s", queryConfig.Name, queryConfig.Query)
	}

	rows, err := e.db.QueryContext(ctx, queryConfig.Query)
	if err != nil {
		if e.config.Debug {
			log.Printf("[DEBUG] Query '%s' failed: %v", queryConfig.Name, err)
		}
		return fmt.Errorf("query execution failed: %w", err)
	}
	defer rows.Close()

	columns, err := rows.Columns()
	if err != nil {
		return fmt.Errorf("failed to get columns: %w", err)
	}

	if e.config.Debug {
		log.Printf("[DEBUG] Query '%s' returned columns: %v", queryConfig.Name, columns)
	}

	// Find value column index
	valueColIndex := -1
	for i, col := range columns {
		if col == queryConfig.ValueColumn {
			valueColIndex = i
			break
		}
	}
	if valueColIndex == -1 {
		return fmt.Errorf("value column '%s' not found in query results", queryConfig.ValueColumn)
	}

	// Find label column indices
	labelIndices := make(map[string]int)
	for colName, labelName := range queryConfig.LabelColumns {
		for i, col := range columns {
			if col == colName {
				labelIndices[labelName] = i
				break
			}
		}
	}

	e.mutex.Lock()
	metric := e.metrics[queryConfig.Name]
	e.mutex.Unlock()

	rowCount := 0
	for rows.Next() {
		rowCount++
		
		// Create slice to hold all column values
		values := make([]interface{}, len(columns))
		valuePtrs := make([]interface{}, len(columns))
		for i := range values {
			valuePtrs[i] = &values[i]
		}

		if err := rows.Scan(valuePtrs...); err != nil {
			return fmt.Errorf("failed to scan row: %w", err)
		}

		// Extract metric value
		valueInterface := values[valueColIndex]
		var metricValue float64

		switch v := valueInterface.(type) {
		case int64:
			metricValue = float64(v)
		case uint64:
			metricValue = float64(v)
		case int32:
			metricValue = float64(v)
		case uint32:
			metricValue = float64(v)
		case int16:
			metricValue = float64(v)
		case uint16:
			metricValue = float64(v)
		case int8:
			metricValue = float64(v)
		case uint8:
			metricValue = float64(v)
		case int:
			metricValue = float64(v)
		case uint:
			metricValue = float64(v)
		case float64:
			metricValue = v
		case float32:
			metricValue = float64(v)
		case bool:
			if v {
				metricValue = 1.0
			} else {
				metricValue = 0.0
			}
		case string:
			if parsed, err := strconv.ParseFloat(v, 64); err == nil {
				metricValue = parsed
			} else {
				return fmt.Errorf("cannot convert value '%s' to float64", v)
			}
		default:
			return fmt.Errorf("unsupported value type: %T", v)
		}

		// Extract labels
		labelValues := make([]string, 0, len(labelIndices))
		labelMap := make(prometheus.Labels)
		
		for labelName, colIndex := range labelIndices {
			labelValue := fmt.Sprintf("%v", values[colIndex])
			labelValues = append(labelValues, labelValue)
			labelMap[labelName] = labelValue
		}

		if e.config.Debug {
			log.Printf("[DEBUG] Query '%s' row: value=%f, labels=%v", queryConfig.Name, metricValue, labelMap)
		}

		// Update metric
		switch strings.ToLower(queryConfig.MetricType) {
		case "gauge":
			if len(labelValues) > 0 {
				metric.(*prometheus.GaugeVec).With(labelMap).Set(metricValue)
			} else {
				metric.(prometheus.Gauge).Set(metricValue)
			}
		case "counter":
			if len(labelValues) > 0 {
				// For counters, we set the value (assuming it's cumulative)
				metric.(*prometheus.CounterVec).With(labelMap).Add(metricValue)
			} else {
				metric.(prometheus.Counter).Add(metricValue)
			}
		}
	}

	if err := rows.Err(); err != nil {
		return fmt.Errorf("row iteration error: %w", err)
	}

	duration := time.Since(start)
	if e.config.Debug {
		log.Printf("[DEBUG] Query '%s' completed: %d rows, took %v", queryConfig.Name, rowCount, duration)
	}

	return nil
}

// runQueries executes all configured queries
func (e *Exporter) runQueries(ctx context.Context) {
	for _, queryConfig := range e.config.Queries {
		if err := e.executeQuery(ctx, queryConfig); err != nil {
			log.Printf("Error executing query '%s': %v", queryConfig.Name, err)
		}
	}
}

// Start begins the query execution loop
func (e *Exporter) Start(ctx context.Context) {
	ticker := time.NewTicker(e.config.QueryInterval)
	defer ticker.Stop()

	// Run queries immediately on start
	e.runQueries(ctx)

	for {
		select {
		case <-ctx.Done():
			log.Println("Stopping query execution")
			return
		case <-ticker.C:
			e.runQueries(ctx)
		}
	}
}

// Close closes the database connection
func (e *Exporter) Close() error {
	return e.db.Close()
}

// loadConfig loads configuration from a JSON or YAML file
func loadConfig(filename string) (*Config, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to open config file: %w", err)
	}
	defer file.Close()

	var config Config
	
	// Determine file format based on extension
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".yaml", ".yml":
		decoder := yaml.NewDecoder(file)
		if err := decoder.Decode(&config); err != nil {
			return nil, fmt.Errorf("failed to decode YAML config: %w", err)
		}
	case ".json":
		decoder := json.NewDecoder(file)
		if err := decoder.Decode(&config); err != nil {
			return nil, fmt.Errorf("failed to decode JSON config: %w", err)
		}
	default:
		// Try to detect format by content
		data, err := os.ReadFile(filename)
		if err != nil {
			return nil, fmt.Errorf("failed to read config file: %w", err)
		}
		
		// Try JSON first
		if err := json.Unmarshal(data, &config); err != nil {
			// Try YAML
			if err := yaml.Unmarshal(data, &config); err != nil {
				return nil, fmt.Errorf("failed to decode config as JSON or YAML: %w", err)
			}
		}
	}

	// Set defaults
	if config.PrometheusPort == 0 {
		config.PrometheusPort = 8080
	}
	if config.QueryInterval == 0 {
		config.QueryInterval = 30 * time.Second
	}
	if config.ClickHouseConfig.Database == "" {
		config.ClickHouseConfig.Database = "default"
	}
	if config.ClickHouseConfig.MaxOpenConns == 0 {
		config.ClickHouseConfig.MaxOpenConns = 10
	}
	if config.ClickHouseConfig.MaxIdleConns == 0 {
		config.ClickHouseConfig.MaxIdleConns = 5
	}

	return &config, nil
}

// createSampleConfig creates a sample configuration file in JSON or YAML format
func createSampleConfig(filename string) error {
	config := Config{
		ClickHouseURL:  "localhost:9000",
		PrometheusPort: 8080,
		QueryInterval:  30 * time.Second,
		Debug:          false,
		ClickHouseConfig: ClickHouseConfig{
			Username:     "default",
			Password:     "",
			Database:     "default",
			MaxOpenConns: 10,
			MaxIdleConns: 5,
		},
		Queries: []QueryConfig{
			{
				Name:        "active_users",
				Query:       "SELECT count() as count FROM users WHERE last_seen > now() - INTERVAL 1 HOUR",
				MetricName:  "active_users_total",
				MetricType:  "gauge",
				Help:        "Number of active users in the last hour",
				ValueColumn: "count",
			},
			{
				Name:        "events_by_type",
				Query:       "SELECT event_type, count() as count FROM events WHERE created_at > now() - INTERVAL 1 HOUR GROUP BY event_type",
				MetricName:  "events_total",
				MetricType:  "gauge",
				Help:        "Number of events by type in the last hour",
				ValueColumn: "count",
				LabelColumns: map[string]string{
					"event_type": "type",
				},
			},
			{
				Name:        "database_size",
				Query:       "SELECT database, sum(bytes_on_disk) as size_bytes FROM system.parts WHERE active = 1 GROUP BY database",
				MetricName:  "clickhouse_database_size_bytes",
				MetricType:  "gauge",
				Help:        "Size of ClickHouse databases in bytes",
				ValueColumn: "size_bytes",
				LabelColumns: map[string]string{
					"database": "database",
				},
			},
		},
	}

	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create config file: %w", err)
	}
	defer file.Close()

	// Determine format based on file extension
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".yaml", ".yml":
		encoder := yaml.NewEncoder(file)
		encoder.SetIndent(2)
		defer encoder.Close()
		return encoder.Encode(config)
	case ".json":
		encoder := json.NewEncoder(file)
		encoder.SetIndent("", "  ")
		return encoder.Encode(config)
	default:
		// Default to JSON for unknown extensions
		encoder := json.NewEncoder(file)
		encoder.SetIndent("", "  ")
		return encoder.Encode(config)
	}
}

func main() {
	var (
		configFile   = flag.String("config", "config.json", "Configuration file path")
		debug        = flag.Bool("debug", false, "Enable debug mode")
		sampleConfig = flag.Bool("sample-config", false, "Create a sample configuration file and exit")
		port         = flag.Int("port", 0, "Prometheus metrics port (overrides config)")
	)
	flag.Parse()

	// Create sample config and exit
	if *sampleConfig {
		if err := createSampleConfig(*configFile); err != nil {
			log.Fatalf("Failed to create sample config: %v", err)
		}
		fmt.Printf("Sample configuration created: %s\n", *configFile)
		return
	}

	// Load configuration
	config, err := loadConfig(*configFile)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// Override config with command line flags
	if *debug {
		config.Debug = true
	}
	if *port > 0 {
		config.PrometheusPort = *port
	}

	if config.Debug {
		masked := *config
		if masked.ClickHouseConfig.Password != "" {
			masked.ClickHouseConfig.Password = "xxxxx"
		}
		log.Printf("[DEBUG] Configuration loaded: %+v", masked)
	}

	// Create exporter
	exporter, err := NewExporter(config)
	if err != nil {
		log.Fatalf("Failed to create exporter: %v", err)
	}
	defer exporter.Close()

	// Set up HTTP server for Prometheus metrics
	http.Handle("/metrics", promhttp.Handler())
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	server := &http.Server{
		Addr: fmt.Sprintf(":%d", config.PrometheusPort),
	}

	// Start HTTP server in a goroutine
	go func() {
		log.Printf("Starting Prometheus metrics server on port %d", config.PrometheusPort)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server failed: %v", err)
		}
	}()

	// Set up context for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle shutdown signals
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Start query execution in a goroutine
	go exporter.Start(ctx)

	log.Println("ClickHouse Prometheus Exporter started")
	if config.Debug {
		log.Printf("[DEBUG] Query interval: %v", config.QueryInterval)
		log.Printf("[DEBUG] Number of queries: %d", len(config.Queries))
	}

	// Wait for shutdown signal
	<-sigChan
	log.Println("Shutdown signal received, stopping...")

	// Cancel context to stop query execution
	cancel()

	// Shutdown HTTP server
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("HTTP server shutdown error: %v", err)
	}

	log.Println("Exporter stopped")
}