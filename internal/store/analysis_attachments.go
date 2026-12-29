package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/kkx600/StarBeacon/internal/assistant"
	"github.com/kkx600/StarBeacon/internal/contract"
	"github.com/kkx600/StarBeacon/internal/llm"
	"github.com/kkx600/StarBeacon/internal/model"
)

// 未发送的附件上限，防止反复上传占满数据库。
const pendingAttachments = 40

var ErrAttachmentQuota = errors.New("未发送的附件过多，请先发送或删除")

// NewAttachment 是解析完成、尚未入库的附件。
type NewAttachment struct {
	assistant.Attachment
	MediaType string
	Image     []byte
	Reference *Reference
}

// Reference 指向附件引用的平台记录。
type Reference struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	SHA256 string `json:"sha256,omitempty"`
}

// AttachmentRecord 是附件的公开信息，不含正文。
type AttachmentRecord struct {
	assistant.Attachment
	MediaType string `json:"media_type"`
	Tokens    int64  `json:"tokens"`
}

func (p *Postgres) SaveAttachment(ctx context.Context, u model.Principal, item NewAttachment) (AttachmentRecord, error) {
	out := AttachmentRecord{Attachment: item.Attachment, MediaType: item.MediaType, Tokens: llm.EstimateTokens(item.Text)}
	if item.Kind == assistant.AttachmentImage {
		out.Tokens = llm.ImageTokens
	}
	out.ID = RandomID("file_")
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, u.TenantID+"/attachments/"+u.ID); err != nil {
			return err
		}
		var pending int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM analysis_attachments WHERE tenant_id=$1 AND created_by=$2 AND job_id IS NULL AND expires_at>now()`, u.TenantID, u.ID).Scan(&pending); err != nil {
			return err
		}
		if pending >= pendingAttachments {
			return ErrAttachmentQuota
		}
		_, err := tx.Exec(ctx, `INSERT INTO analysis_attachments(tenant_id,id,created_by,kind,name,media_type,size,tokens,truncated,body,content,reference,expires_at)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now()+interval '1 day')`,
			u.TenantID, out.ID, u.ID, out.Kind, out.Name, out.MediaType, out.Size, out.Tokens, out.Truncated, item.Text, item.Image, item.Reference)
		return err
	})
	return out, err
}

// Attachment 读取一个附件的正文或图片，只对上传者开放。
func (p *Postgres) Attachment(ctx context.Context, u model.Principal, id string) (NewAttachment, error) {
	var out NewAttachment
	if !contract.ValidID(id) {
		return out, pgx.ErrNoRows
	}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id,kind,name,media_type,size,truncated,body,content,reference FROM analysis_attachments
		 WHERE tenant_id=$1 AND id=$2 AND created_by=$3 AND expires_at>now()`, u.TenantID, id, u.ID).
			Scan(&out.ID, &out.Kind, &out.Name, &out.MediaType, &out.Size, &out.Truncated, &out.Text, &out.Image, &out.Reference)
	})
	return out, err
}

// DeleteAttachment 只删除还没有发送的附件，已发送的随对话一起保留和删除。
func (p *Postgres) DeleteAttachment(ctx context.Context, u model.Principal, id string) error {
	if !contract.ValidID(id) {
		return pgx.ErrNoRows
	}
	return p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM analysis_attachments WHERE tenant_id=$1 AND id=$2 AND created_by=$3 AND job_id IS NULL`, u.TenantID, id, u.ID)
		if err == nil && tag.RowsAffected() == 0 {
			err = pgx.ErrNoRows
		}
		return err
	})
}

// PendingAttachments 按提交顺序返回待发送的附件，任何一个不可用都整体拒绝。
func (p *Postgres) PendingAttachments(ctx context.Context, u model.Principal, ids []string) ([]assistant.Attachment, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	found := map[string]assistant.Attachment{}
	err := p.TenantTx(ctx, u.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id,kind,name,size,truncated,body FROM analysis_attachments
		 WHERE tenant_id=$1 AND created_by=$2 AND id=ANY($3) AND job_id IS NULL AND expires_at>now()`, u.TenantID, u.ID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item assistant.Attachment
			if err := rows.Scan(&item.ID, &item.Kind, &item.Name, &item.Size, &item.Truncated, &item.Text); err != nil {
				return err
			}
			found[item.ID] = item
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	out := make([]assistant.Attachment, 0, len(ids))
	for _, id := range ids {
		item, ok := found[id]
		if !ok {
			return nil, ErrAttachmentMissing
		}
		out = append(out, item)
	}
	return out, nil
}

var ErrAttachmentMissing = errors.New("附件已失效，请重新上传")

// linkAttachments 与作业入库同事务，附件只能属于一次提问，期限跟随对话。
func linkAttachments(ctx context.Context, tx pgx.Tx, u model.Principal, job string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	tag, err := tx.Exec(ctx, `UPDATE analysis_attachments a SET job_id=$3,expires_at=j.expires_at FROM analysis_jobs j
	 WHERE a.tenant_id=$1 AND a.created_by=$2 AND a.id=ANY($4) AND a.job_id IS NULL AND a.expires_at>now() AND j.tenant_id=$1 AND j.id=$3`, u.TenantID, u.ID, job, ids)
	if err == nil && tag.RowsAffected() != int64(len(ids)) {
		err = ErrAttachmentMissing
	}
	return err
}

// AnalysisImages 读取已冻结消息引用的图片。
func (p *Postgres) AnalysisImages(ctx context.Context, tenant, job string, messages []assistant.ChatMessage) ([]llm.Message, error) {
	var ids []string
	for _, message := range messages {
		ids = append(ids, message.Images...)
	}
	images := map[string]llm.Image{}
	if len(ids) > 0 {
		if err := p.TenantTx(ctx, tenant, func(tx pgx.Tx) error {
			// 只能读取同一对话中的图片，编号来自已核对摘要的提示。
			rows, err := tx.Query(ctx, `SELECT a.id,a.media_type,a.content FROM analysis_attachments a JOIN analysis_jobs j ON j.tenant_id=a.tenant_id AND j.id=a.job_id
			 JOIN analysis_jobs c ON c.tenant_id=j.tenant_id AND c.thread_id=j.thread_id WHERE a.tenant_id=$1 AND c.id=$2 AND a.kind='image' AND a.id=ANY($3)`, tenant, job, ids)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id string
				var image llm.Image
				if err := rows.Scan(&id, &image.MediaType, &image.Data); err != nil {
					return err
				}
				images[id] = image
			}
			return rows.Err()
		}); err != nil {
			return nil, err
		}
	}
	out := make([]llm.Message, 0, len(messages))
	for _, message := range messages {
		item := llm.Message{Role: message.Role, Text: message.Text}
		for _, id := range message.Images {
			image, ok := images[id]
			if !ok {
				return nil, ErrAttachmentMissing
			}
			item.Images = append(item.Images, image)
		}
		out = append(out, item)
	}
	return out, nil
}
