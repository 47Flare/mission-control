"""Core-protected admin route factory; importing this module registers nothing."""


def create_admin_blueprint(status_provider):
    # Delay Flask import until Core explicitly activates and registers the plugin.
    from flask import Blueprint, jsonify

    blueprint = Blueprint('ticker_gateway', __name__, url_prefix='/admin/ticker')

    @blueprint.route('/status', methods=['GET'])
    def status():
        payload = status_provider()
        ready = payload['state'] == 'ready'
        return jsonify({'plugin': 'ticker', **payload}), (200 if ready else 503)

    return blueprint
