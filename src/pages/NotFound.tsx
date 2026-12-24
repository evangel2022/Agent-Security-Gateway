import { Link } from 'react-router-dom';
import { Compass, LayoutDashboard } from 'lucide-react';
import { EmptyState } from '../components/ui';

export default function NotFound() {
  return (
    <div className="page">
      <div className="panel" style={{ marginTop: 20 }}>
        <EmptyState
          icon={<Compass size={24} />}
          title="This console route does not exist"
      description="The page you requested is not part of the Agent Security Gateway console. Use the navigation or jump back to the Command Center."
          action={
            <Link to="/" className="btn btn--primary btn--sm">
              <LayoutDashboard size={14} /> Back to Command Center
            </Link>
          }
        />
      </div>
    </div>
  );
}
