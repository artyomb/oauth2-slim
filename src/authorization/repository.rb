# frozen_string_literal: true

require 'sequel'
require 'time'
require_relative 'validation'

Sequel.extension :pg_json_ops

module Authorization
  class PolicyRepository
    attr_reader :db

    def initialize(db)
      @db = db
      db.extension :pg_json
      @model = Class.new(Sequel::Model(db[:authorization_policies]))
      @resource_types = db[:authorization_resource_types]
    end

    def user(id)
      db[:oauth_users].where(id:, deleted_at: nil).first
    end

    def find(id)
      record = @model[id]
      raise Error.new('Policy not found', status: 404, code: 'not_found') unless record

      serialize(record)
    end

    def list(params)
      dataset = @model.select(*(@model.columns - [:definition]))
      dataset = dataset.left_join(:authorization_resource_types, [:resource_type])
                       .select_append(Sequel.function(:coalesce, :cardinality, 'multiple').as(:cardinality))
      dataset = dataset.where(Sequel.ilike(:name, "%#{dataset.escape_like(params['search'])}%")) if params['search'].is_a?(String) && !params['search'].empty?
      dataset = dataset.where(resource_type: Validation.selector(params['resource_type'], 'resource_type')) if params.key?('resource_type') && params['resource_type'] != ''
      if params.key?('active') && params['active'] != ''
        raise Error.new('active must be true or false', status: 400) unless %w[true false].include?(params['active'])

        dataset = dataset.where(active: params['active'] == 'true')
      end
      dataset = dataset.where(Sequel.pg_jsonb_op(:actions).contains([Validation.selector(params['action'], 'action')])) if params.key?('action') && params['action'] != ''
      db.transaction(isolation: :repeatable, read_only: true) do
        result = page(dataset.order(:name, :id), params) { |record| serialize(record) }
        ids = result[:data].map { |record| record[:id] }
        counts = db[:user_policies].where(policy_id: ids).group_and_count(:policy_id).to_hash(:policy_id, :count)
        result[:data].each { |record| record[:assignment_count] = counts.fetch(record[:id], 0) }
        result
      end
    end

    def create(attributes)
      serialize(@model.create(attributes.merge(policy_type: 'filter')))
    end

    def cardinality(resource_type)
      @resource_types.where(resource_type:).get(:cardinality) || 'multiple'
    end

    def set_cardinality(resource_type, cardinality)
      unless %w[single multiple].include?(cardinality)
        raise Error.new('cardinality must be single or multiple')
      end

      db.transaction do
        @resource_types.insert_conflict(target: :resource_type, update: { cardinality: }).insert(resource_type:, cardinality:)
        check_single_assignments!(resource_type) if cardinality == 'single'
      end
      cardinality
    end

    def update(id, attributes, expected_revision:)
      db.transaction do
        record = locked_policy(id)
        check_revision(record, expected_revision)
        record.set(attributes.merge(revision: record[:revision] + 1, updated_at: Time.now.utc))
        record.save
        check_resource_type!(record) if (attributes.keys & %i[active resource_type actions]).any?
        serialize(record)
      end
    end

    def delete(id, expected_revision:)
      db.transaction do
        record = locked_policy(id)
        check_revision(record, expected_revision)
        if record[:active] || db[:user_policies].where(policy_id: id).any?
          raise Error.new('Disable the policy and remove all assignments before deleting it', status: 409, code: 'deletion_conflict')
        end
        record.delete
      end
    end

    def assignments(id, params)
      db.transaction(isolation: :repeatable, read_only: true) do
        find(id)
        dataset = db[:user_policies].where(policy_id: id).join(:oauth_users, id: :user_id)
        dataset = dataset.select(Sequel[:oauth_users][:id], :login, :name, Sequel[:user_policies][:created_at]).order(:login, Sequel[:oauth_users][:id])
        page(dataset, params) { |record| record.merge(type: 'user', created_at: record[:created_at].iso8601) }
      end
    end

    def users(params)
      dataset = db[:oauth_users].where(deleted_at: nil)
      if params['search'].is_a?(String) && !params['search'].empty?
        search = "%#{dataset.escape_like(params['search'])}%"
        dataset = dataset.where(Sequel.|(Sequel.ilike(:login, search), Sequel.ilike(:name, search)))
      end
      db.transaction(isolation: :repeatable, read_only: true) do
        page(dataset.select(:id, :login, :name).order(:login, :id), params) { |record| record }
      end
    end

    def assign(id, user_id, remove: false)
      db.transaction do
        record = locked_policy(id)
        bindings = db[:user_policies]
        if remove
          bindings.where(policy_id: id, user_id:).delete
        else
          subject = db[:oauth_users].where(id: user_id, deleted_at: nil).for_update.first
          raise Error.new('User not found', status: 404, code: 'not_found') unless subject

          bindings.insert_conflict.insert(policy_id: id, user_id:)
          check_resource_type!(record, user_id:)
        end
      end
    end

    def effective(subject_id, resource_type:, action:)
      with_effective_policies(subject_id, resource_type:, action:) do |records|
        records.order(:priority, :id).all.map do |record|
          serialize(record).merge(assigned_via: [{ type: 'user', id: subject_id }])
        end
      end
    end

    def single_definition(subject_id, resource_type:, action:)
      with_effective_policies(subject_id, resource_type:, action:) do |records|
        unless cardinality(resource_type) == 'single'
          raise Error.new('Use /me/policies/definitions for a multiple resource type', status: 400)
        end
        values = records.limit(2).select_map(:definition)
        raise Error.new('Policy not found', status: 404, code: 'not_found') if values.empty?
        cardinality_conflict! if values.size > 1

        values.first.to_h
      end
    end

    private

    def with_effective_policies(subject_id, resource_type:, action:)
      Validation.selector(resource_type, 'resource_type')
      Validation.selector(action, 'action')
      db.transaction(isolation: :repeatable, read_only: true) do
        raise Error.new('User no longer exists', status: 401, code: 'unauthenticated') unless user(subject_id)

        policy_ids = db[:user_policies].where(user_id: subject_id).select(:policy_id)
        records = @model.where(id: policy_ids, active: true, resource_type:)
        yield records.where(Sequel.pg_jsonb_op(:actions).contains([action]))
      end
    end

    def check_resource_type!(record, user_id: nil)
      return unless record[:active]

      resource_type = record[:resource_type]
      # Lock even a default type so switching it to single cannot race this write.
      @resource_types.insert_conflict.insert(resource_type:)
      mode = @resource_types.where(resource_type:).for_update.get(:cardinality)
      check_single_assignments!(resource_type, user_id:) if mode == 'single'
    end

    def check_single_assignments!(resource_type, user_id: nil)
      bindings = db[:authorization_policies].join(:user_policies, policy_id: :id).where(resource_type:, active: true)
      bindings = bindings.where(user_id:) if user_id
      actions = Sequel.function(:jsonb_array_elements_text, :actions)
      cardinality_conflict! if bindings.group(:user_id, actions).having(Sequel.lit('count(*) > 1')).get(:user_id)
    end

    def cardinality_conflict!
      raise Error.new('A user already has an active policy for this resource type and action', status: 409, code: 'cardinality_conflict')
    end

    def locked_policy(id)
      record = @model.where(id:).for_update.first
      raise Error.new('Policy not found', status: 404, code: 'not_found') unless record

      record
    end

    def check_revision(record, expected)
      return if record[:revision] == expected

      raise Error.new('Policy changed; reload and review your edits before saving', status: 409, code: 'stale_revision', current_revision: record[:revision])
    end

    def serialize(record)
      values = record.values.dup
      values.delete(:policy_type)
      values[:actions] = values[:actions].to_a
      values[:definition] = values[:definition].to_h if values.key?(:definition)
      %i[created_at updated_at].each { |field| values[field] = values[field].iso8601(6) }
      values
    end

    def page(dataset, params)
      pagination = Validation.pagination(params)
      { **pagination, total: dataset.count, data: dataset.limit(pagination[:limit], pagination[:offset]).all.map { |record| yield record } }
    end
  end
end
