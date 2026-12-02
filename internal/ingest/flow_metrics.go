package ingest

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	sensorv1 "github.com/kkx600/StarBeacon/api/sensor/v1"
	"github.com/kkx600/StarBeacon/internal/bus"
	"github.com/kkx600/StarBeacon/internal/flowmeter"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *Server) UploadFlowMetrics(ctx context.Context, request *sensorv1.FlowMetricWindow) (*sensorv1.FlowMetricAck, error) {
	if s.ControlOnly {
		return nil, status.Error(codes.Unimplemented, "应用计量由接入进程提供")
	}
	id, err := s.identity(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	window, err := flowmeter.Read(request.GetWindowJson(), now)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "应用计量窗口无效")
	}
	key := window.Key(id.RegistrationID)
	ack := &sensorv1.FlowMetricAck{WindowId: key, Revision: window.Revision}
	assignment, err := s.DB.MeteringAssignment(ctx, id, window.Interface, window.Start)
	if errors.Is(err, pgx.ErrNoRows) {
		return ack, nil
	}
	if err != nil {
		return nil, status.Error(codes.Unavailable, "应用计量域暂不可查询")
	}
	if !window.End().AddDate(0, 0, assignment.Retention).After(now) {
		return ack, nil
	}
	payload := flowmeter.Envelope{Tenant: id.TenantID, Sensor: id.SensorID, Registration: id.RegistrationID,
		Domain: assignment.Domain, Assignment: assignment.Revision, Retention: assignment.Retention, Window: window}
	if err := s.Bus.Publish(ctx, bus.FlowMetricsSubject, key+"/"+strconv.FormatInt(window.Revision, 10), payload); err != nil {
		return nil, status.Error(codes.Unavailable, "应用计量未取得持久接收确认")
	}
	ack.Eligible = true
	return ack, nil
}
