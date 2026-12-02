package store

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/flowmeter"
	"github.com/kkx600/StarBeacon/internal/model"
	"github.com/kkx600/StarBeacon/internal/transport"
)

type MeteringDomain struct {
	Domain       string    `json:"network_domain"`
	Sensor       string    `json:"sensor_id"`
	Registration string    `json:"registration_id"`
	Interface    string    `json:"interface"`
	Revision     int64     `json:"revision"`
	EffectiveAt  time.Time `json:"effective_at"`
	Retention    int       `json:"retention_days"`
}

type MeteringChange struct {
	Domain    string `json:"network_domain"`
	Sensor    string `json:"sensor_id"`
	Interface string `json:"interface"`
	Expected  int64  `json:"expected_revision"`
}

var ErrMeteringDomain = errors.New("计量域、探针或接口无效")

func validMeteringName(domain string) bool {
	return domain != "" && utf8.RuneCountInString(domain) <= 128 && utf8.ValidString(domain) && strings.TrimSpace(domain) == domain && strings.IndexFunc(domain, unicode.IsControl) == -1
}

const meteringColumns = `network_domain,COALESCE(sensor_id,''),COALESCE(registration_id,''),interface,revision,effective_at,retention_days`

func readMeteringDomain(row pgx.Row) (v MeteringDomain, err error) {
	err = row.Scan(&v.Domain, &v.Sensor, &v.Registration, &v.Interface, &v.Revision, &v.EffectiveAt, &v.Retention)
	return
}

func (p *Postgres) MeteringDomains(ctx context.Context, user model.Principal) (items []MeteringDomain, err error) {
	items = []MeteringDomain{}
	err = p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT ON(network_domain) `+meteringColumns+`
		 FROM metering_domains WHERE tenant_id=$1 ORDER BY network_domain,revision DESC`, user.TenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			row, err := readMeteringDomain(rows)
			if err != nil {
				return err
			}
			items = append(items, row)
		}
		return rows.Err()
	})
	return
}

func (p *Postgres) SaveMeteringDomain(ctx context.Context, user model.Principal, input MeteringChange, request string) (item MeteringDomain, err error) {
	if !validMeteringName(input.Domain) || input.Expected < 0 || input.Expected >= 9007199254740991 ||
		input.Sensor != "" && (!contract.ValidID(input.Sensor) || !flowmeter.ValidInterface(input.Interface)) ||
		input.Sensor == "" && (input.Interface != "" || input.Expected == 0) {
		return item, ErrMeteringDomain
	}
	err = p.TenantTx(ctx, user.TenantID, func(tx pgx.Tx) error {
		if err := sensorManager(ctx, tx, user); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, user.TenantID+"/metering"); err != nil {
			return err
		}
		current, err := readMeteringDomain(tx.QueryRow(ctx, `SELECT `+meteringColumns+`
		 FROM metering_domains WHERE tenant_id=$1 AND network_domain=$2 ORDER BY revision DESC LIMIT 1`, user.TenantID, input.Domain))
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if current.Revision == input.Expected+1 && current.Sensor == input.Sensor && current.Interface == input.Interface {
			item = current
			return nil
		}
		if current.Revision != input.Expected {
			return ErrConflict
		}
		var registration string
		if input.Sensor != "" {
			if err := tx.QueryRow(ctx, `SELECT registration_id FROM sensors WHERE tenant_id=$1 AND id=$2 AND active`, user.TenantID, input.Sensor).Scan(&registration); err != nil {
				return err
			}
			var claimed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM
			  (SELECT DISTINCT ON(network_domain) network_domain,sensor_id,registration_id,interface
			   FROM metering_domains WHERE tenant_id=$1 ORDER BY network_domain,revision DESC) d
			  WHERE d.network_domain<>$2 AND d.sensor_id=$3 AND d.registration_id=$4 AND d.interface=$5)`,
				user.TenantID, input.Domain, input.Sensor, registration, input.Interface).Scan(&claimed); err != nil {
				return err
			}
			if claimed {
				return ErrConflict
			}
		}
		item, err = readMeteringDomain(tx.QueryRow(ctx, `INSERT INTO metering_domains(tenant_id,network_domain,revision,sensor_id,registration_id,interface,effective_at,retention_days)
		 VALUES($1,$2,$3,NULLIF($4,''),NULLIF($5,''),$6,date_bin(interval '5 seconds',clock_timestamp(),timestamptz '2000-01-01 00:00:00+00')+interval '5 seconds',
		 COALESCE((SELECT days FROM retention_policies WHERE tenant_id=$1 AND category='network'),180)) RETURNING `+meteringColumns,
			user.TenantID, input.Domain, input.Expected+1, input.Sensor, registration, input.Interface))
		if err != nil {
			return err
		}
		return insertOperationAudit(ctx, tx, user, "metering_domains.save", input.Domain, request)
	})
	return
}

func (p *Postgres) MeteringAssignment(ctx context.Context, sensor transport.SensorIdentity, iface string, start time.Time) (item MeteringDomain, err error) {
	err = p.TenantTx(ctx, sensor.TenantID, func(tx pgx.Tx) error {
		item, err = readMeteringDomain(tx.QueryRow(ctx, `SELECT `+meteringColumns+` FROM metering_domains a
		 WHERE a.tenant_id=$1 AND a.sensor_id=$2 AND a.registration_id=$3 AND a.interface=$4 AND a.effective_at<=$5
		 AND NOT EXISTS(SELECT 1 FROM metering_domains b WHERE b.tenant_id=$1 AND b.network_domain=a.network_domain
		    AND b.effective_at<=$5 AND (b.effective_at,b.revision)>(a.effective_at,a.revision))`,
			sensor.TenantID, sensor.SensorID, sensor.RegistrationID, iface, start))
		return err
	})
	return
}
