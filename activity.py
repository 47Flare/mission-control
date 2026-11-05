"""Read-only overview of the audit records already present in the panel."""
import re
from flask import Blueprint, abort, render_template, request, session
import clients

bp=Blueprint('activity',__name__)
PAGE_SIZE=25

@bp.get('/dashboard/activity')
def index():
    clients.admin_required()
    kind=request.args.get('kind','all')
    raw_page=request.args.get('page','1')
    if kind not in ('all','hosting','server','permission') or not re.fullmatch(r'[0-9]{1,5}',raw_page) or int(raw_page)<1: abort(400)
    page=int(raw_page)
    sql='''SELECT * FROM (
      SELECT a.id AS event_id,a.created_at,a.actor,a.action,'hosting' AS kind,a.hosting_id AS object_id,
             COALESCE(old.name,'') AS previous_name,COALESCE(new.name,'') AS new_name,'' AS detail
      FROM hosting_audit a LEFT JOIN clients old ON old.id=a.previous_client_id LEFT JOIN clients new ON new.id=a.client_id
      UNION ALL
      SELECT a.id AS event_id,a.created_at,a.actor,a.action,'server' AS kind,a.server_id AS object_id,
             '' AS previous_name,COALESCE(s.name,'') AS new_name,a.detail AS detail
      FROM server_audit a LEFT JOIN servers s ON s.id=a.server_id
      UNION ALL
      SELECT a.id AS event_id,a.created_at,a.actor,'permission_change' AS action,'permission' AS kind,a.client_id AS object_id,
             '' AS previous_name,COALESCE(c.name,'') AS new_name,
             a.module || ': ' || a.old_view || '/' || a.old_manage || ' → ' || a.new_view || '/' || a.new_manage AS detail
      FROM client_permission_audit a LEFT JOIN clients c ON c.id=a.client_id
      UNION ALL
      SELECT a.id AS event_id,a.created_at,a.actor,a.action,'permission' AS kind,a.client_id AS object_id,
             '' AS previous_name,COALESCE(c.name,'') AS new_name,
             CASE WHEN a.action='delegation_changed' THEN 'Delegação para ' || COALESCE(related.name,'') || ' · ' || COALESCE(a.module,'') || ': ' || COALESCE(a.old_view,0) || '/' || COALESCE(a.old_manage,0) || ' → ' || COALESCE(a.new_view,0) || '/' || COALESCE(a.new_manage,0)
                  WHEN a.action='permission_changed' THEN COALESCE(identity.email,invite.email,'') || ' · ' || COALESCE(a.module,'') || ': ' || COALESCE(a.old_view,0) || '/' || COALESCE(a.old_manage,0) || ' → ' || COALESCE(a.new_view,0) || '/' || COALESCE(a.new_manage,0)
                  ELSE COALESCE(identity.email,invite.email,'') END AS detail
      FROM user_access_audit a LEFT JOIN clients c ON c.id=a.client_id
      LEFT JOIN clients related ON related.id=a.related_client_id
      LEFT JOIN user_identities identity ON identity.user_id=a.user_id
      LEFT JOIN user_email_invites invite ON invite.user_id=a.user_id
    )'''
    where='' if kind=='all' else ' WHERE kind=?'
    args=() if kind=='all' else (kind,)
    with clients.connect() as db:
        total=db.execute('SELECT COUNT(*) FROM ('+sql+')'+where,args).fetchone()[0]
        rows=db.execute(sql+where+' ORDER BY created_at DESC,kind,event_id DESC LIMIT ? OFFSET ?',args+(PAGE_SIZE,(page-1)*PAGE_SIZE)).fetchall()
    return render_template('activity.html',rows=rows,kind=kind,page=page,has_next=page*PAGE_SIZE<total,csrf=session['csrf'])
