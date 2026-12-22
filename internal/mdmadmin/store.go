package mdmadmin

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type Device struct {
	ID           string
	SerialNumber string
	Type         string
	Enabled      bool
	LastSeenAt   time.Time
	EnrolledAt   time.Time
}

type Command struct {
	UUID        string
	RequestType string
	Status      string
	QueuedAt    time.Time
	ResultAt    *time.Time
	Summary     []Fact
}

type Fact struct {
	Label string
	Value string
}

type Store struct {
	dsn string
}

func NewStore(dsn string) *Store {
	return &Store{dsn: dsn}
}

func (s *Store) connect(ctx context.Context) (*pgx.Conn, error) {
	if s.dsn == "" {
		return nil, fmt.Errorf("storage is not configured")
	}
	return pgx.Connect(ctx, s.dsn)
}

func (s *Store) ListDevices(ctx context.Context) ([]Device, error) {
	conn, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)

	rows, err := conn.Query(ctx, `
		SELECT e.id, COALESCE(d.serial_number, ''), e.type, e.enabled, e.last_seen_at, e.created_at
		FROM enrollments e
		JOIN devices d ON d.id = e.device_id
		WHERE e.user_id IS NULL
		ORDER BY e.last_seen_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var devices []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.SerialNumber, &d.Type, &d.Enabled, &d.LastSeenAt, &d.EnrolledAt); err != nil {
			return nil, err
		}
		devices = append(devices, d)
	}
	return devices, rows.Err()
}

func (s *Store) Device(ctx context.Context, id string) (Device, error) {
	conn, err := s.connect(ctx)
	if err != nil {
		return Device{}, err
	}
	defer conn.Close(ctx)

	var d Device
	err = conn.QueryRow(ctx, `
		SELECT e.id, COALESCE(d.serial_number, ''), e.type, e.enabled, e.last_seen_at, e.created_at
		FROM enrollments e
		JOIN devices d ON d.id = e.device_id
		WHERE e.id = $1 AND e.user_id IS NULL
	`, id).Scan(&d.ID, &d.SerialNumber, &d.Type, &d.Enabled, &d.LastSeenAt, &d.EnrolledAt)
	return d, err
}

func (s *Store) RecentCommands(ctx context.Context, id string) ([]Command, error) {
	conn, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)

	rows, err := conn.Query(ctx, `
		SELECT command_uuid, request_type, COALESCE(status, ''), created_at, result_updated_at, COALESCE(result, '')
		FROM view_queue
		WHERE id = $1
		ORDER BY created_at DESC
		LIMIT 12
	`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var commands []Command
	for rows.Next() {
		var c Command
		var result string
		if err := rows.Scan(&c.UUID, &c.RequestType, &c.Status, &c.QueuedAt, &c.ResultAt, &result); err != nil {
			return nil, err
		}
		c.Summary = summarizeResult(c.RequestType, c.Status, result)
		commands = append(commands, c)
	}
	return commands, rows.Err()
}

func (s *Store) Command(ctx context.Context, enrollmentID, commandUUID string) (Command, error) {
	conn, err := s.connect(ctx)
	if err != nil {
		return Command{}, err
	}
	defer conn.Close(ctx)

	var c Command
	var result string
	err = conn.QueryRow(ctx, `
		SELECT command_uuid, request_type, COALESCE(status, ''), created_at, result_updated_at, COALESCE(result, '')
		FROM view_queue
		WHERE id = $1 AND command_uuid = $2
	`, enrollmentID, commandUUID).Scan(&c.UUID, &c.RequestType, &c.Status, &c.QueuedAt, &c.ResultAt, &result)
	if err != nil {
		return Command{}, err
	}
	c.Summary = summarizeResult(c.RequestType, c.Status, result)
	return c, nil
}
